package com.vuln;

import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.handler.codec.http.*;
import io.netty.handler.codec.http.multipart.*;
import io.netty.util.CharsetUtil;

/**
 * HTTP handler exposing CVE-2024-29025 vulnerability
 * Uses HttpPostRequestDecoder without field limits on chunked data
 */
public class VulnerableHttpHandler extends SimpleChannelInboundHandler<HttpObject> {

    private HttpRequest request;
    private HttpPostRequestDecoder decoder;
    private int fieldCount = 0;
    private long startMemory = 0;

    @Override
    protected void channelRead0(ChannelHandlerContext ctx, HttpObject msg) {
        if (msg instanceof HttpRequest) {
            HttpRequest req = (HttpRequest) msg;
            this.request = req;

            String uri = req.uri();
            HttpMethod method = req.method();

            System.out.println("[VULN] Request: " + method + " " + uri);

            if (uri.equals("/") && method == HttpMethod.GET) {
                handleHealth(ctx);
                return;
            } else if (uri.equals("/api/health") && method == HttpMethod.GET) {
                handleHealth(ctx);
                return;
            } else if (uri.startsWith("/upload") && method == HttpMethod.POST) {
                // Start processing multipart upload
                try {
                    System.out.println("[VULN] Starting multipart upload processing");
                    System.out.println("[VULN] Content-Type: " + req.headers().get(HttpHeaderNames.CONTENT_TYPE));

                    startMemory = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();

                    // VULNERABLE: Create HttpPostRequestDecoder without limits
                    // Attack Vector 1: Many fields accumulate in bodyListHttpData
                    // Attack Vector 2: Incomplete data cumulates in undecodedChunk
                    decoder = new HttpPostRequestDecoder(
                        new DefaultHttpDataFactory(false), // Keep in memory
                        req
                    );

                    fieldCount = 0;

                } catch (Exception e) {
                    System.err.println("[VULN] Error creating decoder: " + e.getMessage());
                    e.printStackTrace();
                    sendError(ctx, HttpResponseStatus.BAD_REQUEST);
                }
                return;
            } else {
                sendError(ctx, HttpResponseStatus.NOT_FOUND);
                return;
            }
        }

        if (msg instanceof HttpContent) {
            HttpContent chunk = (HttpContent) msg;

            if (decoder != null) {
                try {
                    // VULNERABLE: Feed chunks to decoder WITHOUT draining bodyListHttpData
                    // The decoder accumulates fields internally in bodyListHttpData list
                    // We do NOT call hasNext()/next() here - let fields accumulate!
                    decoder.offer(chunk);

                    // Log progress every 50MB of chunks
                    if (chunk.content().readableBytes() > 0) {
                        long currentMemory = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
                        if ((currentMemory - startMemory) > 0 && (currentMemory - startMemory) % (50 * 1024 * 1024) < 10 * 1024 * 1024) {
                            long memoryUsed = currentMemory - startMemory;
                            System.out.println("[VULN] Accumulating... memory used: " + (memoryUsed / 1024 / 1024) + " MB");
                        }
                    }

                } catch (OutOfMemoryError e) {
                    System.err.println("[VULN] ================================");
                    System.err.println("[VULN] OutOfMemoryError during multipart decoding!");
                    System.err.println("[VULN] This demonstrates CVE-2024-29025");
                    System.err.println("[VULN] Fields accumulated in decoder's bodyListHttpData");
                    System.err.println("[VULN] ================================");
                    e.printStackTrace();

                    cleanup();

                    String content = "{\"error\":\"OutOfMemoryError\",\"cve\":\"CVE-2024-29025\"}";
                    sendResponse(ctx, HttpResponseStatus.INTERNAL_SERVER_ERROR, content);
                    return;

                } catch (Exception e) {
                    System.err.println("[VULN] Error processing chunk: " + e.getMessage());
                    e.printStackTrace();
                }
            }

            if (chunk instanceof LastHttpContent) {
                // Request complete - NOW try to access accumulated fields
                if (decoder != null) {
                    try {
                        System.out.println("[VULN] Request complete, now accessing accumulated fields...");

                        // VULNERABLE: Collect ALL fields into a list BEFORE releasing any
                        // This causes all accumulated fields to be held in memory simultaneously
                        java.util.List<InterfaceHttpData> allFields = new java.util.ArrayList<>();

                        while (decoder.hasNext()) {
                            InterfaceHttpData data = decoder.next();
                            allFields.add(data);  // Hold reference - prevents GC
                            fieldCount++;

                            if (fieldCount % 10000 == 0) {
                                long currentMemory = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
                                long memoryUsed = currentMemory - startMemory;
                                System.out.println("[VULN] Collected " + fieldCount + " fields, memory: " + (memoryUsed / 1024 / 1024) + " MB");
                            }
                        }

                        System.out.println("[VULN] All fields collected: " + fieldCount);

                        long endMemory = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
                        long memoryUsed = endMemory - startMemory;
                        System.out.println("[VULN] Memory used: " + (memoryUsed / 1024 / 1024) + " MB");

                        // Now release all fields
                        for (InterfaceHttpData data : allFields) {
                            data.release();
                        }
                        allFields.clear();

                        System.out.println("[VULN] Upload complete");

                        String content = "{\"success\":true,\"fields\":" + fieldCount + ",\"memoryMB\":" + (memoryUsed / 1024 / 1024) + "}";
                        sendResponse(ctx, HttpResponseStatus.OK, content);

                    } catch (OutOfMemoryError e) {
                        System.err.println("[VULN] ================================");
                        System.err.println("[VULN] OutOfMemoryError when holding accumulated fields!");
                        System.err.println("[VULN] CVE-2024-29025 triggered");
                        System.err.println("[VULN] Fields collected before OOM: " + fieldCount);
                        System.err.println("[VULN] ================================");
                        e.printStackTrace();

                        String content = "{\"error\":\"OutOfMemoryError\",\"cve\":\"CVE-2024-29025\",\"fields\":" + fieldCount + "}";
                        sendResponse(ctx, HttpResponseStatus.INTERNAL_SERVER_ERROR, content);

                    } finally {
                        cleanup();
                    }
                } else {
                    sendError(ctx, HttpResponseStatus.BAD_REQUEST);
                }
            }
        }
    }

    private void handleHealth(ChannelHandlerContext ctx) {
        String content = "{\"status\":\"healthy\",\"cve\":\"CVE-2024-29025\"}";
        sendResponse(ctx, HttpResponseStatus.OK, content);
    }

    private void sendResponse(ChannelHandlerContext ctx, HttpResponseStatus status, String content) {
        FullHttpResponse response = new DefaultFullHttpResponse(
            HttpVersion.HTTP_1_1,
            status,
            Unpooled.copiedBuffer(content, CharsetUtil.UTF_8)
        );

        response.headers().set(HttpHeaderNames.CONTENT_TYPE, "application/json");
        response.headers().setInt(HttpHeaderNames.CONTENT_LENGTH, response.content().readableBytes());

        ctx.writeAndFlush(response).addListener(ChannelFutureListener.CLOSE);
    }

    private void sendError(ChannelHandlerContext ctx, HttpResponseStatus status) {
        sendResponse(ctx, status, "{\"error\":\"" + status.reasonPhrase() + "\"}");
    }

    private void cleanup() {
        if (decoder != null) {
            decoder.destroy();
            decoder = null;
        }
        request = null;
        fieldCount = 0;
        startMemory = 0;
    }

    @Override
    public void channelInactive(ChannelHandlerContext ctx) {
        cleanup();
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        System.err.println("[VULN] Exception: " + cause.getMessage());
        cause.printStackTrace();
        cleanup();
        ctx.close();
    }
}
