package org.codehaus.groovy;

import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.detectors.ExpressionDetector;

/** Test-only helper in {@code org.codehaus.groovy} for live {@link StackWalker} verification. */
public final class CodehausGroovyTestEvaluator {

    private CodehausGroovyTestEvaluator() {}

    public static Verdict evaluateReflectiveCall(
            ExpressionDetector detector, String targetClass, String memberName) {
        return detector.checkReflectionInvoke(targetClass, memberName);
    }
}
