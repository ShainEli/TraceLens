package io.tracelens.importer;

/**
 * 事件来源归类（WEB-003，与单机 services/event_source.rs 同口径）：
 * 旧格式采集器 source_file 是文件名（taskschedule.json/download.json/lastactivity.json/installlog.json），
 * TLSC 采集器 source_file 是 {@code tlsc:<分片名>}（tlsc:win_task/tlsc:sys_browser/tlsc:win_last_activity）。
 * 两者 provider/channel 口径不同，故按 source_file 归类，取数统一认两种格式。
 */
final class EventSource {
    private EventSource() {}

    /** 类别对应的来源条件（旧格式文件名模式 + TLSC 来源名），字面量 LIKE，无占位符。未知类别返回 null。 */
    static String categoryCondition(String category) {
        return switch (category) {
            case "task" -> "(source_file LIKE '%taskschedule%' OR source_file LIKE 'tlsc:win_task%')";
            case "download" -> "(source_file LIKE '%download%' OR source_file LIKE 'tlsc:sys_browser%')";
            case "run" -> "(source_file LIKE '%lastactivity%' OR source_file LIKE 'tlsc:win_last_activity%')";
            case "install" -> "(source_file LIKE '%installlog%')";
            default -> null;
        };
    }

    /**
     * sourceFile 过滤值以 {@code category:} 前缀表示按类别取数（认旧格式 + TLSC）；
     * 返回相应来源条件，否则返回 null（调用方回退精确匹配）。前缀后仅接受已知类别，杜绝注入。
     */
    static String sourceFilterClause(String sourceFile) {
        if (sourceFile != null && sourceFile.startsWith("category:")) {
            return categoryCondition(sourceFile.substring("category:".length()));
        }
        return null;
    }
}
