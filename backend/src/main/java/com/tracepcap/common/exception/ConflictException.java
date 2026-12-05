package com.tracepcap.common.exception;

/** The request can't be done in the resource's current state; trying again later may work (409). */
public class ConflictException extends RuntimeException {
  public ConflictException(String message) {
    super(message);
  }
}
