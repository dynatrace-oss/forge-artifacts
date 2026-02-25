<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="s" uri="/struts-tags" %>
<html>
<head>
    <title>Error</title>
</head>
<body>
    <h1>Request Error</h1>
    <s:if test="hasActionErrors()">
        <div style="color: red;">
            <s:actionerror/>
        </div>
    </s:if>
    <p>The request failed. This may indicate:</p>
    <ul>
        <li>Out of Memory condition (text fields or list items too large)</li>
        <li>Total request size exceeded maxSize</li>
        <li>Server exhausted available heap memory</li>
    </ul>
    <p><a href="/">Return to Home</a></p>
</body>
</html>