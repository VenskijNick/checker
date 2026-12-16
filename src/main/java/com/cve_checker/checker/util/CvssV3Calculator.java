package com.cve_checker.checker.util;

import java.util.Map;

/**
 * Calculates the CVSS 3.x base score using the metric weights and equations from the
 * <a href="https://www.first.org/cvss/v3.1/specification-document">FIRST CVSS v3.1 specification</a>.
 * AV, AC, PR, UI, S, C, I and A are parsed from the base vector supplied by OSV.
 */
public final class CvssV3Calculator {
    private static final Map<String, Double> ATTACK_VECTOR = Map.of("N", 0.85, "A", 0.62, "L", 0.55, "P", 0.20);
    private static final Map<String, Double> ATTACK_COMPLEXITY = Map.of("L", 0.77, "H", 0.44);
    private static final Map<String, Double> PRIVILEGES_UNCHANGED = Map.of("N", 0.85, "L", 0.62, "H", 0.27);
    private static final Map<String, Double> PRIVILEGES_CHANGED = Map.of("N", 0.85, "L", 0.68, "H", 0.50);
    private static final Map<String, Double> USER_INTERACTION = Map.of("N", 0.85, "R", 0.62);
    private static final Map<String, Double> IMPACT = Map.of("N", 0.0, "L", 0.22, "H", 0.56);

    private static final double UNCHANGED_IMPACT_MULTIPLIER = 6.42;
    private static final double CHANGED_IMPACT_MULTIPLIER = 7.52;
    private static final double CHANGED_IMPACT_OFFSET = 0.029;
    private static final double CHANGED_IMPACT_SUBTRACTOR = 3.25;
    private static final double CHANGED_IMPACT_EXPONENT_OFFSET = 0.02;
    private static final int CHANGED_IMPACT_EXPONENT = 15;
    private static final double EXPLOITABILITY_MULTIPLIER = 8.22;
    private static final double CHANGED_SCORE_MULTIPLIER = 1.08;
    private static final double MAXIMUM_SCORE = 10.0;
    private static final double ONE_DECIMAL_ROUNDING = 10.0;

    private CvssV3Calculator() {}

    public static Double baseScore(String vector) {
        try {
            Map<String, String> values = CvssVectorParser.parse(vector);
            boolean scopeChanged = values.get("S").equals("C");
            double privileges = (scopeChanged ? PRIVILEGES_CHANGED : PRIVILEGES_UNCHANGED).get(values.get("PR"));
            double exploitability = EXPLOITABILITY_MULTIPLIER
                    * ATTACK_VECTOR.get(values.get("AV"))
                    * ATTACK_COMPLEXITY.get(values.get("AC"))
                    * privileges
                    * USER_INTERACTION.get(values.get("UI"));
            double impactSubscore = 1 - (1 - IMPACT.get(values.get("C")))
                    * (1 - IMPACT.get(values.get("I")))
                    * (1 - IMPACT.get(values.get("A")));
            double impact = scopeChanged
                    ? CHANGED_IMPACT_MULTIPLIER * (impactSubscore - CHANGED_IMPACT_OFFSET)
                            - CHANGED_IMPACT_SUBTRACTOR * Math.pow(
                                    impactSubscore - CHANGED_IMPACT_EXPONENT_OFFSET, CHANGED_IMPACT_EXPONENT)
                    : UNCHANGED_IMPACT_MULTIPLIER * impactSubscore;
            if (impact <= 0) return 0.0;
            double score = scopeChanged ? CHANGED_SCORE_MULTIPLIER * (impact + exploitability) : impact + exploitability;
            return Math.ceil(Math.min(score, MAXIMUM_SCORE) * ONE_DECIMAL_ROUNDING) / ONE_DECIMAL_ROUNDING;
        } catch (IllegalArgumentException | NullPointerException e) {
            return null;
        }
    }
}
