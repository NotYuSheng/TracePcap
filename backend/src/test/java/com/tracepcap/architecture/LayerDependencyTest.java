package com.tracepcap.architecture;

import static com.tngtech.archunit.library.freeze.FreezingArchRule.freeze;

import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition;
import com.tngtech.archunit.library.dependencies.SlicesRuleDefinition;

/**
 * Enforces the module boundaries described in {@code docs/architecture/layers.rst} (#512).
 *
 * <p><b>Most of these rules are frozen, not green.</b> The codebase violates them today; freezing
 * records the current violations as an accepted baseline so the build fails only on <em>new</em>
 * ones. Each refactor slice deletes violations from the store. <b>The store must only ever
 * shrink.</b> A rule with no violations when it's added (the knowledge rules, #822) is green
 * instead: no store entry, and any violation fails the build.
 *
 * <p>This is the mechanism #416 lacked. That epic established "dependency direction is always
 * feature → analysis, never the reverse", and the rule eroded anyway — because nothing enforced it.
 *
 * <p>Violation stores live in {@code src/test/resources/archunit_store} (see
 * {@code archunit.properties}). To accept a deliberate new violation, run once with
 * {@code -Darchunit.freeze.store.default.allowStoreUpdate=true} and justify it in the PR.
 */
@AnalyzeClasses(
    packages = "com.tracepcap",
    importOptions = {ImportOption.DoNotIncludeTests.class})
class LayerDependencyTest {

  /**
   * Modules must consume {@code analysis} through its published seam — {@code analysis.spi} (ports),
   * {@code analysis.dto}, and the {@code public static} core types on {@code PcapParserService} —
   * never its repositories or JPA entities.
   *
   * <p>A repository import couples a module to how analysis stores data; an entity import couples it
   * to the schema. Both make the ingest pipeline unchangeable without touching every consumer, which
   * is the cost measured in #512: 71 such imports against a single use of the {@code spi} package
   * that exists precisely to prevent them.
   *
   * <p>{@code analysis}' own classes are exempt — the rule governs crossing the boundary, not
   * working inside it.
   *
   * <p><b>Accepted, not pending:</b> the frozen violations on {@code
   * DeviceClassifierService.classify} are not a bypass and should not be "fixed" by rewriting that
   * class. It <em>implements</em> the {@link com.tracepcap.analysis.spi.HostClassifier} port, whose
   * own signature returns {@code HostClassificationEntity} — so the class touches the entity because
   * the seam hands it over, which is the contract working as designed. This rule matches on package
   * names and cannot tell "reached around the port" from "used the type the port gave you". Removing
   * them requires changing what {@code HostClassifier} returns (the entity conceptually belongs
   * to {@code hostclassification} but physically lives in {@code analysis.entity} for JPA's sake) —
   * a schema-shaped change, tracked separately, not part of the seam migration.
   */
  @ArchTest
  static final ArchRule modules_use_analysis_spi_not_its_internals =
      freeze(
          ArchRuleDefinition.noClasses()
              .that()
              .resideOutsideOfPackage("com.tracepcap.analysis..")
              .should()
              .dependOnClassesThat()
              .resideInAnyPackage(
                  "com.tracepcap.analysis.repository..", "com.tracepcap.analysis.entity..")
              .because(
                  "cross-module access to analysis must go through analysis.spi / analysis.dto"
                      + " (#512); reaching into repositories or entities pins the ingest pipeline"
                      + " in place"));

  /**
   * No dependency cycles between modules.
   *
   * <p>Two exist today:
   *
   * <ul>
   *   <li>{@code monitor ↔ insights} — each imports the other's repositories and entities. Note
   *       {@code monitor → insights} already uses an event ({@code NodeRoleChangedEvent}), so the
   *       decoupling pattern is present and simply not applied consistently.
   *   <li>{@code analysis ↔ file} — {@code file} needs only {@code AsyncAnalysisService}: a single
   *       narrow edge, and the natural first candidate for an event or a port.
   * </ul>
   *
   * <p>A cycle means neither module can be understood, tested, or extracted on its own.
   */
  @ArchTest
  static final ArchRule no_module_cycles =
      freeze(
          SlicesRuleDefinition.slices()
              .matching("com.tracepcap.(*)..")
              .namingSlices("$1")
              .should()
              .beFreeOfCycles());

  /**
   * Stage rule 4 (docs/architecture/layers.rst): raw-capture access is confined to Ingest
   * byte-plumbing ({@code file} — mergecap), Extract eager or lazy ({@code analysis},
   * {@code hostlog}, {@code extraction}), and evidence export ({@code conversation} — raw-frame
   * download). Everything else reads the database; a scanner needing raw data means a missing
   * extractor, not a licence to shell out.
   *
   * <p>{@code ProcessBuilder} is the enforceable proxy for external-tool invocation (tshark,
   * ndpiReader, suricata, mergecap — all go through it). Known grey case, frozen rather than
   * blessed: {@code FilterService} validates LLM-generated display filters against the pcap.
   */
  @ArchTest
  static final ArchRule raw_capture_access_is_confined_to_extract_stage =
      freeze(
          ArchRuleDefinition.noClasses()
              .that()
              .resideOutsideOfPackages(
                  "com.tracepcap.analysis..",
                  "com.tracepcap.hostlog..",
                  "com.tracepcap.extraction..",
                  "com.tracepcap.file..",
                  "com.tracepcap.conversation..")
              .should()
              .dependOnClassesThat()
              .haveFullyQualifiedName("java.lang.ProcessBuilder")
              .because(
                  "only Ingest plumbing, Extract (eager or lazy), and evidence export may touch"
                      + " the capture (#512 stage rule 4); everything downstream reads the DB"));

  /**
   * The layering direction #416 established: the ingest pipeline owns ports, feature modules
   * implement them. {@code analysis} must never depend on the modules above it.
   *
   * <p>This rule currently has <b>zero</b> violations — #416's core invariant held. It is frozen
   * anyway so a regression is reported as "analysis reached upward" rather than as an anonymous
   * slice violation, and so the store documents that this boundary is clean.
   */
  @ArchTest
  static final ArchRule analysis_does_not_depend_on_feature_modules =
      freeze(
          ArchRuleDefinition.noClasses()
              .that()
              .resideInAPackage("com.tracepcap.analysis..")
              .should()
              .dependOnClassesThat()
              .resideInAnyPackage(
                  "com.tracepcap.monitor..",
                  "com.tracepcap.story..",
                  "com.tracepcap.insights..",
                  "com.tracepcap.cluster..",
                  "com.tracepcap.policy..",
                  "com.tracepcap.subnets..",
                  "com.tracepcap.report..",
                  "com.tracepcap.tracer..",
                  "com.tracepcap.filter..")
              .because(
                  "#416: dependency direction is always feature → analysis, never the reverse"));

  /**
   * The Represent stage (#822, {@code docs/architecture/layers.rst}) reads other modules only
   * through their published ports: {@code *.spi}, plus {@code analysis.dto} and {@code common}.
   * A contributor that reaches into a service, repository or entity ties the board to how another
   * module works inside, and every consumer of the board inherits that coupling.
   *
   * <p><b>Green, not frozen</b>: there are no violations, so any new one fails the build.
   */
  @ArchTest
  static final ArchRule knowledge_reads_other_modules_through_their_ports =
      ArchRuleDefinition.noClasses()
          .that()
          .resideInAPackage("com.tracepcap.knowledge..")
          .should()
          .dependOnClassesThat(
              JavaClass.Predicates.resideInAPackage("com.tracepcap..")
                  .and(
                      DescribedPredicate.not(
                          JavaClass.Predicates.resideInAnyPackage(
                              "com.tracepcap.knowledge..",
                              "com.tracepcap.common..",
                              "com.tracepcap.*.spi..",
                              "com.tracepcap.analysis.dto.."))))
          .because(
              "the knowledge board reads other modules only through their ports (#822): *.spi,"
                  + " analysis.dto and common");

  /**
   * Only Narrate and Present read the Represent stage (#822): {@code story} (the narrative, the
   * chat, and the detectors that share its beacon and TLS helpers) and {@code report}. A module
   * elsewhere that needs a fact from the board declares a port it owns and {@code knowledge}
   * implements it, as Monitor does with {@code monitor.spi.CaptureTechniques}: the dependency
   * points into the reader's port, not into the board.
   *
   * <p><b>Green, not frozen</b>: there are no violations, so any new one fails the build.
   */
  @ArchTest
  static final ArchRule only_narrate_and_present_read_knowledge =
      ArchRuleDefinition.noClasses()
          .that()
          .resideOutsideOfPackages(
              "com.tracepcap.knowledge..", "com.tracepcap.story..", "com.tracepcap.report..")
          .should()
          .dependOnClassesThat()
          .resideInAPackage("com.tracepcap.knowledge..")
          .because(
              "only Narrate and Present read the knowledge board directly (#822); other stages"
                  + " ask through a port they own");
}
