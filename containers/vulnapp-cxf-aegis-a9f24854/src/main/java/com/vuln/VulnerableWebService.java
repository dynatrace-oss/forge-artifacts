package com.vuln;

import org.apache.cxf.Bus;
import org.apache.cxf.BusFactory;
import org.apache.cxf.jaxws.EndpointImpl;
import org.apache.cxf.transport.servlet.CXFServlet;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import javax.jws.WebMethod;
import javax.jws.WebParam;
import javax.jws.WebService;
import javax.xml.ws.Endpoint;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;

@WebService(serviceName = "VulnerableService")
public class VulnerableWebService {

    @WebMethod
    public String processUserData(
            @WebParam(name = "userData") Object userData,
            @WebParam(name = "dataType") String dataType) {

        try {
            String result = "Processed data of type: " + (userData != null ? userData.getClass().getName() : "null");
            
            if (dataType != null && !dataType.isEmpty()) {
                result += ", specified type: " + dataType;
            }

            return result;

        } catch (Exception e) {
            return "Error processing data: " + e.getMessage();
        }
    }

    @WebMethod
    public String fetchResource(@WebParam(name = "resourceUrl") String resourceUrl) {
        StringBuilder response = new StringBuilder();

        try {
            URL url = new URL(resourceUrl);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);

            int responseCode = conn.getResponseCode();
            response.append("Status: success, ");
            response.append("ResponseCode: ").append(responseCode).append(", ");
            response.append("URL: ").append(resourceUrl);

            if (responseCode == 200) {
                BufferedReader in = new BufferedReader(new InputStreamReader(conn.getInputStream()));
                StringBuilder content = new StringBuilder();
                String inputLine;

                while ((inputLine = in.readLine()) != null) {
                    content.append(inputLine);
                }
                in.close();

                String contentStr = content.toString();
                response.append(", Content: ").append(contentStr.substring(0, Math.min(500, contentStr.length())));
            }

            conn.disconnect();

        } catch (Exception e) {
            response.append("Status: error, Error: ").append(e.getMessage()).append(", URL: ").append(resourceUrl);
        }

        return response.toString();
    }

    @WebMethod
    public String getHealth() {
        return "Vulnerable CXF Aegis SOAP Service - CVE-2024-28752";
    }
}

@Configuration
class WebServiceConfig {

    @Bean
    public ServletRegistrationBean<CXFServlet> cxfServlet() {
        return new ServletRegistrationBean<>(new CXFServlet(), "/services/*");
    }

    @Bean
    public Endpoint endpoint() {
        Bus bus = BusFactory.getDefaultBus();
        EndpointImpl endpoint = new EndpointImpl(bus, new VulnerableWebService());
        endpoint.publish("/VulnerableService");

        org.apache.cxf.aegis.databinding.AegisDatabinding aegisBinding = new org.apache.cxf.aegis.databinding.AegisDatabinding();
        endpoint.getServer().getEndpoint().getService().setDataBinding(aegisBinding);

        return endpoint;
    }
}
