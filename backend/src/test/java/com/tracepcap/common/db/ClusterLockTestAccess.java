package com.tracepcap.common.db;

/** Lets tests outside the package read a job's lock key. */
public final class ClusterLockTestAccess {
  private ClusterLockTestAccess() {}

  public static long key(String name) {
    return ClusterLock.key(name);
  }
}
