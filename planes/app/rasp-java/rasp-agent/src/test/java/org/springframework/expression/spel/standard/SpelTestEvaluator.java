package org.springframework.expression.spel.standard;

import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.detectors.ExpressionDetector;

/**
 * Test-only helper residing in the real {@code org.springframework.expression.spel.standard}
 * package so OpenJDK {@link StackWalker} observes an authentic SpEL frame on the live call stack.
 */
public final class SpelTestEvaluator {

    private SpelTestEvaluator() {}

    public static Verdict evaluateReflectiveCall(
            ExpressionDetector detector, String targetClass, String memberName) {
        return detector.checkReflectionInvoke(targetClass, memberName);
    }

    public static Verdict evaluateReflectiveCallAtDepth(
            ExpressionDetector detector, String targetClass, String memberName, int depth) {
        return recurseReflection(detector, targetClass, memberName, depth);
    }

    private static Verdict recurseReflection(
            ExpressionDetector detector, String targetClass, String memberName, int remaining) {
        if (remaining <= 0) {
            return detector.checkReflectionInvoke(targetClass, memberName);
        }
        return io.xdr.rasp.RaspAuditRemediationTest.bounceReflection(
                detector, targetClass, memberName, remaining - 1);
    }

    public static Verdict evaluateProcessExec(ExpressionDetector detector, String command) {
        return detector.checkProcessExecution(command);
    }
}
