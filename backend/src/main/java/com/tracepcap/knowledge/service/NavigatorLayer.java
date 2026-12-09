package com.tracepcap.knowledge.service;

import com.tracepcap.common.attack.AttackMatrix;
import com.tracepcap.common.attack.AttackTag;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * A capture's ATT&amp;CK techniques as a MITRE ATT&amp;CK Navigator layer (#1480): the JSON file
 * analysts load into the Navigator (layer format 4.5). A file, so it works offline. Navigator layers
 * hold techniques, so tactic-only tags go in the layer's description instead.
 */
public final class NavigatorLayer {

  private NavigatorLayer() {}

  /** One technique in the layer. {@code tactic} is the Navigator's tactic short name. */
  public record Technique(String techniqueID, String tactic, int score, String comment, boolean enabled) {}

  /**
   * The layer.
   *
   * @param versions the ATT&amp;CK, Navigator and layer-format versions it's written for
   */
  public record Layer(
      String name,
      Map<String, String> versions,
      String domain,
      String description,
      List<Technique> techniques,
      Map<String, Object> gradient,
      boolean hideDisabled) {}

  /** The layer for these tactics. A technique's score is how much evidence stands behind it. */
  public static Layer of(String captureName, List<CategoryCoverage.CategoryStatus> tactics) {
    List<Technique> out = new ArrayList<>();
    List<String> tacticOnly = new ArrayList<>();
    int max = 1;
    for (CategoryCoverage.CategoryStatus s : tactics) {
      Map<String, List<AttackTagging.TechniqueEvidence>> byTechnique = new LinkedHashMap<>();
      for (AttackTagging.TechniqueEvidence e : s.techniques()) {
        if (e.tag().techniqueId() == null) {
          tacticOnly.add(e.tag().tacticName() + " (" + source(e.tag()) + ": " + e.evidence() + ")");
        } else {
          byTechnique.computeIfAbsent(e.tag().techniqueId(), k -> new ArrayList<>()).add(e);
        }
      }
      for (var entry : byTechnique.entrySet()) {
        int score = entry.getValue().stream().mapToInt(AttackTagging.TechniqueEvidence::count).sum();
        max = Math.max(max, score);
        String comment = String.join("; ", entry.getValue().stream()
            .map(e -> source(e.tag()) + ": " + e.evidence()).toList());
        out.add(new Technique(entry.getKey(), shortName(s.category().attackId()), score, comment, true));
      }
    }
    String description = "From TracePcap's analysis of " + captureName + ". Score: the answers or IDS alerts"
        + " behind each technique; the comment says where each tag came from."
        + (tacticOnly.isEmpty() ? "" : " Tactics with no technique claimed: " + String.join("; ", tacticOnly) + ".");
    Map<String, Object> gradient = new LinkedHashMap<>();
    gradient.put("colors", List.of("#fef3c7", "#b45309"));
    gradient.put("minValue", 0);
    gradient.put("maxValue", max);
    return new Layer("TracePcap: " + captureName,
        Map.of("attack", AttackMatrix.VERSION.replace("v", ""), "navigator", "5.1.0", "layer", "4.5"),
        "enterprise-attack", description, out, gradient, false);
  }

  /** The Navigator's short name for a tactic: "Command and Control" → "command-and-control". */
  static String shortName(String tacticId) {
    String name = AttackMatrix.tacticName(tacticId);
    return name == null ? null : name.toLowerCase(Locale.ROOT).replace(' ', '-');
  }

  private static String source(AttackTag tag) {
    return switch (tag.source()) {
      case RULE -> "IDS rule's own tag";
      case CHECK -> "TracePcap check " + tag.basis();
      case RULE_CLASS -> "IDS rule class " + tag.basis();
      case ANALYST -> "added by " + tag.basis();
      case DETECTION_RULE -> "detection rule " + tag.basis();
    };
  }
}
