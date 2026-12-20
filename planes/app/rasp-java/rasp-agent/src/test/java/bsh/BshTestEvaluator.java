package bsh;

import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.detectors.ExpressionDetector;

/** Test-only helper in {@code bsh} for live {@link StackWalker} verification. */
public final class BshTestEvaluator {

    private BshTestEvaluator() {}

    public static Verdict evaluateReflectiveCall(
            ExpressionDetector detector, String targetClass, String memberName) {
        return detector.checkReflectionInvoke(targetClass, memberName);
    }
}
