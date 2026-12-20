package org.thymeleaf;

import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.detectors.ExpressionDetector;

/** Test-only helper in {@code org.thymeleaf} for live {@link StackWalker} verification. */
public final class ThymeleafTestEvaluator {

    private ThymeleafTestEvaluator() {}

    public static Verdict evaluateReflectiveCall(
            ExpressionDetector detector, String targetClass, String memberName) {
        return detector.checkReflectionInvoke(targetClass, memberName);
    }
}
