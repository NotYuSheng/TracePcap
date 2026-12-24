package com.tracepcap.knowledge.service;

import static com.tracepcap.common.attack.AttackMatrix.COMMAND_AND_CONTROL;
import static com.tracepcap.common.attack.AttackMatrix.CREDENTIAL_ACCESS;
import static com.tracepcap.common.attack.AttackMatrix.EXECUTION;
import static com.tracepcap.common.attack.AttackMatrix.EXFILTRATION;
import static com.tracepcap.common.attack.AttackMatrix.LATERAL_MOVEMENT;

import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.common.net.ServicePorts;
import com.tracepcap.knowledge.contributor.KerberosContributor;
import com.tracepcap.knowledge.contributor.LateralMovementContributor;
import com.tracepcap.knowledge.spi.Answer;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;

/**
 * What each of TracePcap's checks shows, in ATT&amp;CK terms (#1477). A technique is claimed only
 * when the answer holds what it takes: a lateral move names the operation it saw, a C2 its port.
 * Otherwise the check gives its tactic alone, since a technique nothing in the capture shows is a
 * guess. Each tag files under the tactic ATT&amp;CK puts the technique in, which isn't always the
 * check's own category: a service started on another host is Execution, found by the
 * lateral-movement check.
 */
public final class CheckTechniques {

  private CheckTechniques() {}

  private static AttackTag tech(String tactic, String id, String name, String check) {
    return AttackTag.technique(tactic, id, name, AttackTag.Source.CHECK, check);
  }

  /**
   * The tags one answered check gives.
   *
   * @param portsOf the ports a C2 address was seen on, from the alert records (never null)
   */
  public static List<AttackTag> of(Answer answer, Function<String, Collection<Integer>> portsOf) {
    String check = answer.question();
    var a = answer.attributes();
    List<AttackTag> out = new ArrayList<>();
    switch (check) {
      case "c2", "honeypot-c2" -> {
        Set<Integer> odd = new TreeSet<>();
        for (String address : c2Addresses(answer)) {
          for (Integer p : portsOf.apply(address)) {
            if (p != null && p > 0 && !ServicePorts.isInfrastructure(p)) odd.add(p);
          }
        }
        out.add(odd.isEmpty()
            ? AttackTag.tactic(COMMAND_AND_CONTROL, AttackTag.Source.CHECK, check)
            : tech(COMMAND_AND_CONTROL, "T1571", "Non-Standard Port", check + ": port " + join(odd)));
      }
      case "beaconing" -> {
        // Its timer shows the C2 tactic; over a web port it also shows the protocol it hides in.
        Object port = a.get("port");
        boolean web = port instanceof Number n && Set.of(80, 443, 8080, 8443).contains(n.intValue());
        out.add(web
            ? tech(COMMAND_AND_CONTROL, "T1071.001", "Application Layer Protocol: Web Protocols",
                check + ": port " + port)
            : AttackTag.tactic(COMMAND_AND_CONTROL, AttackTag.Source.CHECK, check));
      }
      case "remote-access" ->
          out.add(tech(COMMAND_AND_CONTROL, "T1219", "Remote Access Software",
              check + (a.get("tool") != null ? ": " + a.get("tool") : "")));
      case "downloads" ->
          out.add(tech(COMMAND_AND_CONTROL, "T1105", "Ingress Tool Transfer", check));
      case "data-transfer" ->
          // Where the data went isn't known to be the C2 channel or another one, so no technique.
          out.add(AttackTag.tactic(EXFILTRATION, AttackTag.Source.CHECK, check));
      case "lateral-movement" -> {
        Object list = a.get("techniques");
        if (list instanceof Collection<?> seen && !seen.isEmpty()) {
          for (Object s : seen) out.addAll(lateral(String.valueOf(s), check));
        } else {
          out.add(AttackTag.tactic(LATERAL_MOVEMENT, AttackTag.Source.CHECK, check));
        }
      }
      case "kerberos-attack" -> {
        Object t = a.get("technique");
        if (KerberosContributor.PASSWORD_GUESSING.equals(t)) {
          out.add(tech(CREDENTIAL_ACCESS, "T1110", "Brute Force", check + ": password guessing"));
        } else if (KerberosContributor.WEAK_TICKET.equals(t)) {
          out.add(tech(CREDENTIAL_ACCESS, "T1558", "Steal or Forge Kerberos Tickets",
              check + ": weak tickets"));
        } else {
          out.add(AttackTag.tactic(CREDENTIAL_ACCESS, AttackTag.Source.CHECK, check));
        }
      }
      default -> {
        // victim, signed-in-user, malware, honeypot activity: who and what, not a tactic.
      }
    }
    return out.stream().distinct().toList();
  }

  /**
   * The C2 servers an answer names: a c2 answer's {@code address}, a honeypot-c2 answer's {@code c2}
   * list. Empty for every other check.
   */
  public static List<String> c2Addresses(Answer answer) {
    var a = answer.attributes();
    List<String> out = new ArrayList<>();
    if ("c2".equals(answer.question()) && a.get("address") != null) {
      out.add(String.valueOf(a.get("address")));
    } else if ("honeypot-c2".equals(answer.question()) && a.get("c2") instanceof Collection<?> list) {
      list.forEach(x -> { if (x != null) out.add(String.valueOf(x)); });
    }
    return out;
  }

  /** One lateral-movement operation in ATT&amp;CK terms; all but WMI ride on SMB. */
  static List<AttackTag> lateral(String operation, String check) {
    String basis = check + ": " + operation;
    return switch (operation) {
      case LateralMovementContributor.REMOTE_SERVICE -> List.of(
          tech(LATERAL_MOVEMENT, "T1021.002", "SMB/Windows Admin Shares", basis),
          tech(EXECUTION, "T1569.002", "Service Execution", basis));
      case LateralMovementContributor.SCHEDULED_TASK -> List.of(
          tech(LATERAL_MOVEMENT, "T1021.002", "SMB/Windows Admin Shares", basis),
          tech(EXECUTION, "T1053.005", "Scheduled Task", basis));
      case LateralMovementContributor.WMI_EXEC -> List.of(
          AttackTag.tactic(LATERAL_MOVEMENT, AttackTag.Source.CHECK, basis),
          tech(EXECUTION, "T1047", "Windows Management Instrumentation", basis));
      case LateralMovementContributor.ADMIN_SHARE_COPY -> List.of(
          tech(LATERAL_MOVEMENT, "T1021.002", "SMB/Windows Admin Shares", basis),
          tech(LATERAL_MOVEMENT, "T1570", "Lateral Tool Transfer", basis));
      case LateralMovementContributor.DCSYNC -> List.of(
          tech(CREDENTIAL_ACCESS, "T1003.006", "DCSync", basis));
      default -> List.of(AttackTag.tactic(LATERAL_MOVEMENT, AttackTag.Source.CHECK, basis));
    };
  }

  private static String join(Set<Integer> ports) {
    return String.join(", ", ports.stream().map(String::valueOf).toList());
  }
}
