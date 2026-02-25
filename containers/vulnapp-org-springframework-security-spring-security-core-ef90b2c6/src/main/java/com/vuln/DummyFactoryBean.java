package com.vuln;

import org.springframework.beans.factory.FactoryBean;
import org.springframework.stereotype.Component;

@Component
public class DummyFactoryBean implements FactoryBean<String> {
    // This FactoryBean is required for CVE-2024-38810 to trigger
    // The vulnerability occurs when FactoryBeans are present in the context

    @Override
    public String getObject() throws Exception {
        return "DummyFactoryBeanValue";
    }

    @Override
    public Class<?> getObjectType() {
        return String.class;
    }

    @Override
    public boolean isSingleton() {
        return true;
    }
}
