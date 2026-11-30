package com.tracepcap.architecture;

import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition;
import com.tracepcap.common.net.IpLocality;
import com.tracepcap.common.net.LocalityRules;

/**
 * Concepts with one definition must also have one way in (#1342). The Shared Vocabulary check
 * (#733) stops a concept's literals from being copied; it can't see a caller reaching past the
 * entry point to the bare definition, which is how the investigation answers came to ignore the
 * operator's custom ranges while the graph honoured them (#1338).
 *
 * <p>Not frozen: there are no violations to accept, and a new one should fail the build.
 */
@AnalyzeClasses(
    packages = "com.tracepcap",
    importOptions = {ImportOption.DoNotIncludeTests.class})
class SharedConceptTest {

  /**
   * "Is this address local" is asked of {@link LocalityRules}: from {@code KnowledgeContext},
   * {@code ScanContext}, or {@code LocalityPolicy}. Only the policy layers custom ranges over the
   * RFC ranges, and GeoIP wants the bare RFC answer (a private address has no geography).
   */
  @ArchTest
  static final ArchRule locality_goes_through_the_policy =
      ArchRuleDefinition.noClasses()
          .that()
          .resideOutsideOfPackages("com.tracepcap.common.net..", "com.tracepcap.policy.service..")
          .and()
          .doNotHaveFullyQualifiedName("com.tracepcap.analysis.service.GeoIpService")
          .should()
          .callMethod(IpLocality.class, "isLocal", String.class)
          .because(
              "IpLocality.isLocal ignores the operator's custom ranges: ask LocalityRules from"
                  + " KnowledgeContext.locality(), ScanContext.locality() or LocalityPolicy (#1338)");

  /**
   * The bare RFC rules are the policy's answer when no range is configured, and a context's
   * fallback when the ranges can't be read; production code doesn't pick them itself.
   */
  @ArchTest
  static final ArchRule rfc_only_rules_are_only_a_default =
      ArchRuleDefinition.noClasses()
          .that()
          .resideOutsideOfPackages("com.tracepcap.common.net..", "com.tracepcap.policy.service..")
          .and()
          .doNotHaveFullyQualifiedName("com.tracepcap.knowledge.spi.KnowledgeContext")
          .and()
          .doNotHaveFullyQualifiedName("com.tracepcap.story.service.LazyScanContext")
          .should()
          .accessField(LocalityRules.class, "RFC_ONLY")
          .because(
              "production code takes LocalityRules from the policy, custom ranges included"
                  + " (#1338)");

  /**
   * An address string is read by {@code Cidr.addressBytes} and matched by {@code CidrBlock}
   * (#1354). {@code InetAddress.getByName} on anything that isn't a literal (a MAC endpoint, free
   * text) is a DNS lookup, which offline hangs until it times out, and five hand-rolled CIDR
   * matchers each guarded that differently, or not at all.
   */
  @ArchTest
  static final ArchRule addresses_are_read_by_cidr =
      ArchRuleDefinition.noClasses()
          .that()
          .resideOutsideOfPackage("com.tracepcap.common.net..")
          .should()
          .callMethod(java.net.InetAddress.class, "getByName", String.class)
          .orShould()
          .callMethod(java.net.InetAddress.class, "getAllByName", String.class)
          .because(
              "read an address with Cidr.addressBytes and match it with CidrBlock.contains: never a"
                  + " DNS lookup (#1354)");

  /**
   * A capture's networks are read by {@code NetworkSegmentReader} (#1357): from its DHCP leases and
   * its IPv6 router advertisements. Five readers each called {@code NetworkSegments.of} on the
   * leases alone, and any one left on that path would see a dual-stack VLAN without its IPv6 half.
   */
  @ArchTest
  static final ArchRule networks_are_read_whole =
      ArchRuleDefinition.noClasses()
          .that()
          .doNotHaveFullyQualifiedName("com.tracepcap.analysis.service.NetworkSegmentReader")
          .and()
          .doNotHaveFullyQualifiedName("com.tracepcap.analysis.service.NetworkSegments")
          .should()
          .callMethod(
              com.tracepcap.analysis.service.NetworkSegments.class, "of", java.util.List.class)
          .orShould()
          .callMethod(
              com.tracepcap.analysis.service.NetworkSegments.class,
              "of",
              java.util.List.class,
              java.util.List.class)
          .because(
              "read a capture's networks with NetworkSegmentReader.of: leases and router adverts (#1357)");

  /**
   * The geo cache is read by address through {@code findByIps}, which batches: one IN with a scan
   * capture's 200k addresses ran the analysis out of heap and past Postgres's bind limit (#1374).
   */
  @ArchTest
  static final ArchRule geo_cache_is_read_in_batches =
      ArchRuleDefinition.noClasses()
          .that()
          .doNotHaveFullyQualifiedName("com.tracepcap.analysis.repository.IpGeoInfoRepository")
          .should()
          .callMethod(
              com.tracepcap.analysis.repository.IpGeoInfoRepository.class,
              "findAllByIpIn",
              java.util.Collection.class)
          .because("read the geo cache with findByIps, which batches the IN (#1374)");

  /**
   * Every stored {@code LocalDateTime} is UTC, and {@code ServerTime} is the one way to and from an
   * instant (#1403). Packet times went in with the system zone and came out as UTC, eight hours
   * late; a class picking its own zone, or the JVM's, is how that starts again.
   */
  @ArchTest
  static final ArchRule local_times_convert_through_server_time =
      ArchRuleDefinition.noClasses()
          .that()
          .resideOutsideOfPackage("com.tracepcap.common.time..")
          .should()
          .callMethod(
              java.time.LocalDateTime.class,
              "ofInstant",
              java.time.Instant.class,
              java.time.ZoneId.class)
          .orShould()
          .callMethod(
              java.time.LocalDateTime.class,
              "ofEpochSecond",
              long.class,
              int.class,
              java.time.ZoneOffset.class)
          .orShould()
          .callMethod(java.time.LocalDateTime.class, "toInstant", java.time.ZoneOffset.class)
          .orShould()
          .callMethod(java.time.LocalDateTime.class, "toEpochSecond", java.time.ZoneOffset.class)
          .orShould()
          .callMethod(java.time.LocalDateTime.class, "atZone", java.time.ZoneId.class)
          .orShould()
          .callMethod(java.time.LocalDateTime.class, "atOffset", java.time.ZoneOffset.class)
          .orShould()
          .callMethod(java.time.ZoneId.class, "systemDefault")
          .orShould()
          .callMethod(java.time.ZoneId.class, "of", String.class)
          .orShould()
          .callMethod(java.time.OffsetDateTime.class, "toLocalDateTime")
          .orShould()
          .callMethod(java.time.ZonedDateTime.class, "toLocalDateTime")
          .orShould()
          .callMethod(java.util.TimeZone.class, "setDefault", java.util.TimeZone.class)
          .because(
              "a stored LocalDateTime is UTC: convert it with ServerTime, never with a zone of your own"
                  + " (#1403)");

  /**
   * A scheduled job runs on every backend instance: with several, it must go through ClusterLock so
   * one runs it (#381). SuricataRuleset manages each instance's own engine, and stuck-file
   * reconciliation is instance-local recovery (multi-instance work is #1391).
   */
  @ArchTest
  static final ArchRule scheduled_jobs_run_on_one_instance =
      ArchRuleDefinition.methods()
          .that()
          .areAnnotatedWith(org.springframework.scheduling.annotation.Scheduled.class)
          .and()
          .areDeclaredInClassesThat()
          .doNotHaveFullyQualifiedName("com.tracepcap.analysis.service.SuricataRuleset")
          .and()
          .areDeclaredInClassesThat()
          .doNotHaveFullyQualifiedName(
              "com.tracepcap.reconciliation.StuckFileReconciliationService")
          .should(
              new com.tngtech.archunit.lang.ArchCondition<
                  com.tngtech.archunit.core.domain.JavaMethod>(
                  "call ClusterLock.runAlone, directly or through a method of its own class") {
                @Override
                public void check(
                    com.tngtech.archunit.core.domain.JavaMethod m,
                    com.tngtech.archunit.lang.ConditionEvents events) {
                  if (!reachesRunAlone(m, 2)) {
                    events.add(
                        com.tngtech.archunit.lang.SimpleConditionEvent.violated(
                            m,
                            m.getFullName()
                                + " is @Scheduled but doesn't go through ClusterLock.runAlone"));
                  }
                }
              })
          .because(
              "with several backends each would run the job: wrap it in ClusterLock.runAlone (#381)");

  /**
   * Whether {@code m} calls ClusterLock.runAlone, itself or via its own class's methods
   * (depth-limited).
   */
  private static boolean reachesRunAlone(com.tngtech.archunit.core.domain.JavaMethod m, int depth) {
    for (var call : m.getMethodCallsFromSelf()) {
      var target = call.getTarget();
      if (target.getOwner().isEquivalentTo(com.tracepcap.common.db.ClusterLock.class)
          && target.getName().equals("runAlone")) {
        return true;
      }
      if (depth > 0 && target.getOwner().equals(m.getOwner())) {
        for (var resolved : target.resolveMember().stream().toList()) {
          if (resolved instanceof com.tngtech.archunit.core.domain.JavaMethod own
              && reachesRunAlone(own, depth - 1)) {
            return true;
          }
        }
      }
    }
    return false;
  }
}
