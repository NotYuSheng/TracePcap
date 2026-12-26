/**
 * The <b>Represent</b> stage (#822): everything TracePcap has concluded about a capture, normalised
 * into one typed, graded knowledge board (entities, relationships and findings, each graded
 * MEASURED / REPORTED / INFERRED) that the checks, the chat, the story and the reports all read.
 *
 * <p>It sits between Adjudicate and Narrate (see {@code docs/architecture/layers.rst} and {@code
 * docs/architecture/knowledge-layer.rst}). A {@code KnowledgeContributor} posts facts to the board
 * and a {@code StandardQuestion} answers from it; both are discovered, so adding one is adding one
 * class.
 *
 * <p><b>Boundaries</b>, enforced by {@code LayerDependencyTest}:
 *
 * <ul>
 *   <li>It reads other modules only through their published ports ({@code *.spi}) and {@code
 *       common}, never their services, repositories or entities.
 *   <li>Only Narrate and Present read it ({@code story}, {@code report}). A module elsewhere that
 *       needs a fact from the board asks through a port it owns and this module implements, as
 *       Monitor does with {@code monitor.spi.CaptureTechniques}.
 * </ul>
 *
 * <p><b>Built on read, not stored</b>: the board is assembled from the stored analysis when it's
 * read. Materialising it once after extraction, so every stage reads one stored graph, is a
 * deliberate later step, worth it only if Scan modules need the board or assembling it becomes
 * slow (#822; the likely triggers are #819's continuous investigation and #1702's log sources).
 */
package com.tracepcap.knowledge;
