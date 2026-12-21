package com.wireprism.http;

import com.wireprism.model.HttpRequest;
import com.wireprism.model.HttpResponse;

import java.io.IOException;

/**
 * Abstraction for WirePrism's strictly passive HTTP transport layer.
 */
public interface HttpClientService extends AutoCloseable {
    HttpResponse execute(HttpRequest request) throws IOException, InterruptedException;

    @Override
    default void close() {
        // Default no-op for stateless or mock implementations.
    }
}
