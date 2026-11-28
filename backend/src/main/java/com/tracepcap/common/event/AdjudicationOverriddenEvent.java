package com.tracepcap.common.event;

import java.util.UUID;

/**
 * Published when a human overrides (or clears an override on), or adds evidence to, an adjudicated
 * question for a file: the generic counterpart of {@link NodeRoleChangedEvent}. It names the
 * {@code question} that changed, so the runner re-runs only the adjudicators that answer it or read
 * it (#1329); overriding the vantage point needn't re-answer every host's identity.
 *
 * <p>Lives in {@code common} as shared vocabulary (#512 slice 3): the publisher (the generic
 * override service) and the consumer ({@link com.tracepcap.insights.service.AdjudicatorRunner}) must
 * not depend on each other's modules. Re-adjudication IS staleness — an override re-entering the
 * vote is the architecture's loop rule made concrete.
 */
public record AdjudicationOverriddenEvent(UUID fileId, String question) {}
