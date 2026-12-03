"""Generate a synthetic middleware log package for deployment smoke tests.

  python3 make_sample.py OUT.zip [--lines N] [--size-mb M]

The archive holds nginx "combined" access logs and a small nginx error log, so the middleware
module imports the access stream without any real customer data. --size-mb keeps adding access
log volumes (50,000 unique lines each) until the archive reaches roughly that size, to exercise
streamed uploads.
"""

import argparse
import io
import os
import random
import zipfile
from datetime import datetime, timedelta

METHODS = ["GET", "POST", "HEAD", "PUT"]
PATHS = ["/", "/index.html", "/api/v1/items", "/static/app.js", "/login", "/upload", "/health"]
STATUS = [200] * 8 + [304, 404, 500]
AGENTS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "curl/8.5.0", "python-requests/2.32.0"]
VOLUME_LINES = 50000


class Clock:
    def __init__(self, start):
        self.moment = start
        self.index = 0

    def line(self):
        index = self.index
        self.index += 1
        self.moment += timedelta(milliseconds=370)
        ip = "10.%d.%d.%d" % (index % 250 + 1, index // 250 % 250 + 1, index // 62500 % 250 + 1)
        status = STATUS[index % len(STATUS)]
        # The random token keeps neighbouring lines different, so compression stays realistic.
        return '%s - - [%s] "%s %s?sid=%s HTTP/1.1" %d %d "%s" "%s"\n' % (
            ip, self.moment.strftime("%d/%b/%Y:%H:%M:%S +0800"), METHODS[index % len(METHODS)],
            PATHS[index % len(PATHS)], os.urandom(8).hex(), status, random.randint(200, 9000),
            "https://example.invalid/" if index % 5 == 0 else "-", AGENTS[index % len(AGENTS)])


def error_lines(count, start):
    lines = []
    moment = start
    for index in range(count):
        moment += timedelta(seconds=3)
        lines.append("%s [error] %d#0: *%d open() \"/srv/www/missing-%d.html\" failed (2: No such file or directory), "
                     "client: 10.9.%d.%d, server: example.invalid, request: \"GET /missing-%d.html HTTP/1.1\", "
                     "host: \"example.invalid\"\n" % (
                         moment.strftime("%Y/%m/%d %H:%M:%S"), 7 + index % 900, index + 1, index,
                         index % 250 + 1, index % 200 + 10, index))
        if index % 3 == 0:
            lines.append("%s [warn] %d#0: *%d an upstream response was buffered to a temporary file\n"
                         % (moment.strftime("%Y/%m/%d %H:%M:%S"), 7 + index % 900, index + 1))
    return "".join(lines)


def write_volume(archive, name, clock, count):
    """Write one access log volume line by line; returns its uncompressed size."""
    size = 0
    with archive.open(name, "w") as stream:
        block = io.StringIO()
        for _ in range(count):
            line = clock.line()
            block.write(line)
            size += len(line.encode())
            if block.tell() >= 1 << 20:
                stream.write(block.getvalue().encode())
                block = io.StringIO()
        stream.write(block.getvalue().encode())
    return size


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out")
    parser.add_argument("--lines", type=int, default=2000, help="access log lines before any size padding")
    parser.add_argument("--size-mb", type=float, default=0, help="pad with extra volumes to about this archive size")
    args = parser.parse_args()

    clock = Clock(datetime(2026, 11, 23, 9, 0, 0))
    total = args.lines
    with zipfile.ZipFile(args.out, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
        write_volume(archive, "access.log", clock, args.lines)
        archive.writestr("error.log", error_lines(120, datetime(2026, 11, 23, 9, 0, 0)))
    if args.size_mb:
        target = args.size_mb * 1024 * 1024
        volume = 1
        while os.path.getsize(args.out) < target:
            with zipfile.ZipFile(args.out, "a", zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
                write_volume(archive, "access_%d.log" % volume, clock, VOLUME_LINES)
            volume += 1
            total += VOLUME_LINES
    print("%s: %d access lines, %.1f MiB" % (args.out, total, os.path.getsize(args.out) / 1048576))


if __name__ == "__main__":
    main()
