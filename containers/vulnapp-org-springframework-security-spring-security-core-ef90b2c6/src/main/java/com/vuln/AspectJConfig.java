package com.vuln;

import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.EnableAspectJAutoProxy;

@Configuration
@EnableAspectJAutoProxy(proxyTargetClass = true)
public class AspectJConfig {
    // This enables AnnotationAwareAspectJAutoProxyCreator
    // Required for CVE-2024-38810 to trigger
}
