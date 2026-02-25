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
    <p>This may indicate Out of Memory condition.</p>
    <p><a href="/">Return to Home</a></p>
</body>
</html>
