package org.apache.groovy;

import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.detectors.ExpressionDetector;

/** Test-only helper in {@code org.apache.groovy} for live {@link StackWalker} verification. */
public final class GroovyTestEvaluator {

    private GroovyTestEvaluator() {}

    public static Verdict evaluateReflectiveCall(
            ExpressionDetector detector, String targetClass, String memberName) {
        return detector.checkReflectionInvoke(targetClass, memberName);
    }
}
