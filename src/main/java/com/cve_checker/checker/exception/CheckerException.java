package com.cve_checker.checker.exception;

public class CheckerException extends RuntimeException {
    public CheckerException(String message) {
        super(message);
    }

    public CheckerException(String message, Throwable cause) {
        super(message, cause);
    }
}
