package com.f5bigiprest.automation.rest;

import lombok.Getter;

/**
 * A failed iControl REST call. {@link #getStatus()} is the HTTP status, or {@code -1} when the BIG-IP
 * could not be reached at all, so callers can tell "unreachable" from "rejected" from "refused".
 */
@Getter
public class BigIpRestException extends Exception {

    public static final int UNREACHABLE = -1;

    private final int status;
    private final String method;
    private final String path;

    public BigIpRestException(String method, String path, int status, String message) {
        super(message);
        this.method = method;
        this.path = path;
        this.status = status;
    }

    public BigIpRestException(String method, String path, String message, Throwable cause) {
        super(message, cause);
        this.method = method;
        this.path = path;
        this.status = UNREACHABLE;
    }

    public boolean isNotFound() {
        return status == 404;
    }

    public boolean isUnauthorized() {
        return status == 401;
    }

    public boolean isForbidden() {
        return status == 403;
    }

    public boolean isUnreachable() {
        return status == UNREACHABLE;
    }
}
