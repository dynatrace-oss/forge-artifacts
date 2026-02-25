<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="s" uri="/struts-tags" %>
<html>
<head>
    <title>Upload Success</title>
</head>
<body>
    <h1>Request Processed Successfully</h1>
    <s:if test="hasActionMessages()">
        <div style="color: green;">
            <s:actionmessage/>
        </div>
    </s:if>
    <p><a href="/">Return to Home</a></p>
</body>
</html>