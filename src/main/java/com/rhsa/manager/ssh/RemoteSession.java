package com.rhsa.manager.ssh;

import java.io.IOException;
import java.time.Duration;

/** An authenticated connection to one server. */
public interface RemoteSession extends AutoCloseable {
    CommandResult exec(String command, Duration timeout) throws IOException;

    @Override
    void close();
}
