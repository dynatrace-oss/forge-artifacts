package com.vuln;

import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.handler.codec.http.*;
import io.netty.util.CharsetUtil;

import java.util.Map;

/**
 * Handler that echoes back parsed HTTP headers as JSON.
 * Used to demonstrate CVE-2019-16869: Netty accepts headers with
 * whitespace before the colon (e.g., "Transfer-Encoding : chunked").
 */
public class HttpServerHandler extends SimpleChannelInboundHandler<FullHttpRequest> {

    @Override
    protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest request) {
        String uri = request.uri();

        if (uri.equals("/api/health")) {
            sendJson(ctx, "{\"status\":\"UP\",\"server\":\"netty-4.1.41.Final\",\"cve\":\"CVE-2019-16869\"}");
            return;
        }

        // Echo back all parsed headers as JSON
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"uri\":\"").append(escapeJson(uri)).append("\",");
        sb.append("\"method\":\"").append(request.method().name()).append("\",");
        sb.append("\"protocolVersion\":\"").append(request.protocolVersion().text()).append("\",");
        sb.append("\"decoderResult\":\"").append(request.decoderResult().isSuccess() ? "SUCCESS" : "FAILURE").append("\",");

        if (!request.decoderResult().isSuccess() && request.decoderResult().cause() != null) {
            sb.append("\"decoderError\":\"").append(escapeJson(request.decoderResult().cause().getMessage())).append("\",");
        }

        sb.append("\"headers\":{");
        boolean first = true;
        for (Map.Entry<String, String> entry : request.headers()) {
            if (!first) sb.append(",");
            sb.append("\"").append(escapeJson(entry.getKey())).append("\":\"")
              .append(escapeJson(entry.getValue())).append("\"");
            first = false;
        }
        sb.append("},");

        // Show specific headers of interest for smuggling
        sb.append("\"transferEncoding\":").append(
            request.headers().contains(HttpHeaderNames.TRANSFER_ENCODING)
                ? "\"" + escapeJson(request.headers().get(HttpHeaderNames.TRANSFER_ENCODING)) + "\""
                : "null").append(",");
        sb.append("\"contentLength\":").append(
            request.headers().contains(HttpHeaderNames.CONTENT_LENGTH)
                ? "\"" + request.headers().get(HttpHeaderNames.CONTENT_LENGTH) + "\""
                : "null").append(",");

        // Body content
        String body = request.content().toString(CharsetUtil.UTF_8);
        sb.append("\"bodyLength\":").append(body.length()).append(",");
        sb.append("\"body\":\"").append(escapeJson(body.length() > 1000 ? body.substring(0, 1000) : body)).append("\"");
        sb.append("}");

        sendJson(ctx, sb.toString());
    }

    private void sendJson(ChannelHandlerContext ctx, String json) {
        FullHttpResponse response = new DefaultFullHttpResponse(
            HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
            Unpooled.copiedBuffer(json, CharsetUtil.UTF_8));
        response.headers().set(HttpHeaderNames.CONTENT_TYPE, "application/json");
        response.headers().set(HttpHeaderNames.CONTENT_LENGTH, response.content().readableBytes());
        response.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.CLOSE);
        ctx.writeAndFlush(response).addListener(ChannelFutureListener.CLOSE);
    }

    private String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        System.err.println("Handler error: " + cause.getMessage());
        ctx.close();
    }
}
