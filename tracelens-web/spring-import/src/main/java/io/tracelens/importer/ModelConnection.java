package io.tracelens.importer;

import java.net.URI;

record ModelConnection(URI endpoint, String secret) {
    ModelConnection {
        if (endpoint == null || secret == null) throw new IllegalArgumentException("Invalid model connection");
    }
}
