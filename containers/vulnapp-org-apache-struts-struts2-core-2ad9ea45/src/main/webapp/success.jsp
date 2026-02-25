<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="s" uri="/struts-tags" %>
<!DOCTYPE html>
<html>
<head>
    <title>Upload Success</title>
</head>
<body>
    <h1>File Upload Successful</h1>
    <s:if test="hasActionMessages()">
        <div style="color: green;">
            <s:actionmessage/>
        </div>
    </s:if>
    <p><a href="/">Back to home</a></p>
</body>
</html>
