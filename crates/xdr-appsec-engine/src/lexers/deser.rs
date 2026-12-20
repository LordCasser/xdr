//! Multi-runtime deserialization gadget hierarchy and JNDI URI analyzer.

use crate::fuel::{BudgetExceeded, Fuel};
use crate::lexers::{Finding, truncate_evidence};
use crate::policy::JvmPolicyOverrides;

const DANGEROUS_JNDI_SCHEMES: &[&str] = &[
    "ldap:",
    "ldaps:",
    "rmi:",
    "iiop:",
    "iiopname:",
    "corba:",
    "corbaname:",
    "dns:",
    "nds:",
    "nis:",
];

const HIGH_RISK_GADGET_PATTERNS: &[&str] = &[
    "org.apache.commons.collections.functors.InvokerTransformer",
    "org.apache.commons.collections.functors.ChainedTransformer",
    "org.apache.commons.collections.functors.InstantiateTransformer",
    "org.apache.commons.collections.map.LazyMap",
    "org.apache.commons.collections4.functors.InvokerTransformer",
    "org.apache.commons.collections4.functors.ChainedTransformer",
    "org.apache.commons.collections4.functors.InstantiateTransformer",
    "org.apache.commons.collections4.comparators.TransformingComparator",
    "org.apache.commons.collections.comparators.TransformingComparator",
    "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",
    "org.apache.xalan.xsltc.trax.TemplatesImpl",
    "com.sun.org.apache.xalan.internal.xsltc.runtime.AbstractTranslet",
    "org.apache.xalan.xsltc.runtime.AbstractTranslet",
    "javax.management.BadAttributeValueExpException",
    "com.sun.rowset.JdbcRowSetImpl",
    "sun.reflect.annotation.AnnotationInvocationHandler",
    "org.apache.naming.factory.BeanFactory",
    "javax.el.ELProcessor",
    "jakarta.el.ELProcessor",
    "org.codehaus.groovy.runtime.MethodClosure",
    "org.codehaus.groovy.runtime.ConvertedClosure",
    "org.apache.commons.beanutils.BeanComparator",
    "org.springframework.jndi.support.SimpleJndiBeanFactory",
    "org.springframework.context.support.ClassPathXmlApplicationContext",
    "org.springframework.context.support.FileSystemXmlApplicationContext",
    "com.sun.org.apache.bcel.internal.util.ClassLoader",
    "org.apache.tomcat.dbcp.dbcp2.BasicDataSource",
    "org.apache.commons.dbcp.BasicDataSource",
    "com.mchange.v2.c3p0.JndiRefForwardingDataSource",
    "com.mchange.v2.c3p0.WrapperConnectionPoolDataSource",
    "ch.qos.logback.core.db.JNDIConnectionSource",
    "org.hibernate.jmx.StatisticsService",
];

const SHORT_GADGET_CLASS_NAMES: &[&str] = &[
    "InvokerTransformer",
    "ChainedTransformer",
    "LazyMap",
    "TemplatesImpl",
    "BadAttributeValueExpException",
    "JdbcRowSetImpl",
    "AnnotationInvocationHandler",
    "TransformingComparator",
    "ELProcessor",
    "MethodClosure",
];

/// Evaluates a deserialization class hierarchy or JNDI lookup target.
pub(crate) fn analyze(
    runtime: &str,
    type_name: &str,
    hierarchy: &[String],
    jndi_uri: &str,
    overrides: &JvmPolicyOverrides,
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    fuel.consume_usize(type_name.len().max(1))?;
    fuel.consume_usize(jndi_uri.len().max(1))?;

    // 1. JNDI URI scheme check (`ldap:`, `ldaps:`, `rmi:`, `iiop:`, `corba:`, `corbaname:`,
    // `iiopname:`, `dns:`, `nds:`, `nis:` with or without `//`).
    let trimmed_uri = jndi_uri.trim();
    if !trimmed_uri.is_empty() {
        let lower_uri = trimmed_uri.to_ascii_lowercase();
        if let Some(scheme) = DANGEROUS_JNDI_SCHEMES
            .iter()
            .find(|&&s| matches_jndi_scheme(&lower_uri, s))
        {
            return Ok(Some(Finding {
                rule_id: "deser.jndi_injection".to_string(),
                ioa_id: "IOA-APP-DESER-002".to_string(),
                category: "deserialization".to_string(),
                high_confidence: true,
                detail: format!("dangerous JNDI lookup scheme `{scheme}` blocked ({runtime})"),
                evidence: truncate_evidence(trimmed_uri, 180),
            }));
        }
    }

    // Collect all class names in the target + hierarchy normalized to dot notation.
    let mut classes: Vec<String> = Vec::with_capacity(hierarchy.len() + 1);
    if !type_name.trim().is_empty() {
        classes.push(normalize_class_name(type_name));
    }
    for h in hierarchy {
        fuel.consume_usize(h.len().max(1))?;
        if !h.trim().is_empty() {
            classes.push(normalize_class_name(h));
        }
    }

    if classes.is_empty() {
        return Ok(None);
    }

    // 2. Policy explicit blocklist overrides take precedence over allowlists.
    for cls in &classes {
        fuel.consume(1)?;
        for blocked in &overrides.blocked_deser_prefixes {
            fuel.consume(1)?;
            let b = normalize_class_name(blocked);
            if !b.is_empty() && cls.starts_with(&b) {
                return Ok(Some(Finding {
                    rule_id: "deser.blocked_class".to_string(),
                    ioa_id: "IOA-APP-DESER-003".to_string(),
                    category: "deserialization".to_string(),
                    high_confidence: true,
                    detail: format!("class `{cls}` matches policy blocked deserialization prefix"),
                    evidence: truncate_evidence(cls, 180),
                }));
            }
        }
    }

    // 3. Policy explicit allowlist prefixes (dot-segment boundary enforced).
    if !overrides.allowed_deser_prefixes.is_empty() {
        let mut all_allowed = true;
        for cls in &classes {
            fuel.consume(1)?;
            let matched = overrides.allowed_deser_prefixes.iter().any(|p| {
                let norm_p = normalize_class_name(p);
                matches_dot_prefix(cls, &norm_p)
            });
            if !matched {
                all_allowed = false;
                break;
            }
        }
        if all_allowed {
            return Ok(None);
        }
    }

    // 4. Built-in high-confidence gadget detection.
    let mut has_priority_queue = false;
    let mut has_bean_factory = false;
    let mut has_el_processor = false;

    for cls in &classes {
        fuel.consume(2)?;
        if cls == "java.util.PriorityQueue" || cls.ends_with(".PriorityQueue") {
            has_priority_queue = true;
        }
        if cls.contains("BeanFactory") {
            has_bean_factory = true;
        }
        if cls.contains("ELProcessor") {
            has_el_processor = true;
        }

        if let Some(&gadget) = HIGH_RISK_GADGET_PATTERNS
            .iter()
            .find(|&&g| cls == g || cls.starts_with(g))
        {
            return Ok(Some(Finding {
                rule_id: "deser.gadget_chain".to_string(),
                ioa_id: "IOA-APP-DESER-001".to_string(),
                category: "deserialization".to_string(),
                high_confidence: true,
                detail: format!("high-risk deserialization gadget `{gadget}` detected ({runtime})"),
                evidence: truncate_evidence(cls, 180),
            }));
        }

        let simple_name = cls.rsplit('.').next().unwrap_or(cls);
        if SHORT_GADGET_CLASS_NAMES.contains(&simple_name) {
            return Ok(Some(Finding {
                rule_id: "deser.gadget_chain".to_string(),
                ioa_id: "IOA-APP-DESER-001".to_string(),
                category: "deserialization".to_string(),
                high_confidence: true,
                detail: format!("deserialization gadget class `{cls}` detected ({runtime})"),
                evidence: truncate_evidence(cls, 180),
            }));
        }
    }

    if has_bean_factory && has_el_processor {
        return Ok(Some(Finding {
            rule_id: "deser.gadget_chain".to_string(),
            ioa_id: "IOA-APP-DESER-001".to_string(),
            category: "deserialization".to_string(),
            high_confidence: true,
            detail: format!("BeanFactory + ELProcessor gadget chain detected ({runtime})"),
            evidence: truncate_evidence(&classes.join(" -> "), 180),
        }));
    }

    if has_priority_queue
        && classes
            .iter()
            .any(|c| c.contains("Comparator") && !c.starts_with("java.lang."))
    {
        return Ok(Some(Finding {
            rule_id: "deser.gadget_chain".to_string(),
            ioa_id: "IOA-APP-DESER-001".to_string(),
            category: "deserialization".to_string(),
            high_confidence: true,
            detail: format!("PriorityQueue paired with non-JDK comparator gadget ({runtime})"),
            evidence: truncate_evidence(&classes.join(" -> "), 180),
        }));
    }

    Ok(None)
}

fn matches_jndi_scheme(lower_uri: &str, scheme: &str) -> bool {
    let bytes = lower_uri.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = lower_uri[search_from..].find(scheme) {
        let pos = search_from + rel;
        let boundary_ok =
            pos == 0 || (!bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_');
        if boundary_ok {
            return true;
        }
        search_from = pos + scheme.len();
    }
    false
}

fn matches_dot_prefix(cls: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    if prefix.ends_with('.') {
        cls.starts_with(prefix)
    } else {
        cls == prefix
            || (cls.starts_with(prefix) && cls.as_bytes().get(prefix.len()) == Some(&b'.'))
    }
}

fn normalize_class_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('[');
    let unwrapped = if let Some(inner) = trimmed.strip_prefix('L').and_then(|s| s.strip_suffix(';'))
    {
        inner
    } else {
        trimmed
    };
    unwrapped.replace('/', ".")
}
