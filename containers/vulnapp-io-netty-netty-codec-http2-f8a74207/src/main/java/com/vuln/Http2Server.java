package com.vuln;

import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http2.*;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.util.SelfSignedCertificate;

import javax.net.ssl.SSLException;
import java.security.cert.CertificateException;

public class Http2Server {
    private static final int PORT = 8080;

    public static void main(String[] args) throws Exception {
        System.out.println("[*] Starting vulnerable Netty HTTP/2 server on port " + PORT);
        System.out.println("[VULN] Server vulnerable to CVE-2025-55163 (MadeYouReset)");
        System.out.println("[VULN] Netty version: 4.1.116.Final (vulnerable)");
        System.out.println("[VULN] Max concurrent streams: 100 (can be bypassed)");

        // Create self-signed certificate for HTTP/2 (requires TLS)
        SelfSignedCertificate ssc = new SelfSignedCertificate();
        SslContext sslContext = configureTLS(ssc);

        EventLoopGroup bossGroup = new NioEventLoopGroup(1);
        EventLoopGroup workerGroup = new NioEventLoopGroup();

        try {
            ServerBootstrap bootstrap = new ServerBootstrap();
            bootstrap.group(bossGroup, workerGroup)
                    .channel(NioServerSocketChannel.class)
                    .childHandler(new Http2ServerInitializer(sslContext));

            Channel channel = bootstrap.bind(PORT).sync().channel();
            System.out.println("[*] HTTP/2 server started successfully");
            System.out.println("[VULN] Server will reset streams on malformed control frames");
            System.out.println("[VULN] WINDOW_UPDATE with increment 0 triggers RST_STREAM");
            System.out.println("[VULN] Frames on half-closed streams trigger RST_STREAM");
            System.out.println("[VULN] Backend continues processing reset streams (resource exhaustion)");

            channel.closeFuture().sync();
        } finally {
            bossGroup.shutdownGracefully();
            workerGroup.shutdownGracefully();
        }
    }

    private static SslContext configureTLS(SelfSignedCertificate ssc) throws SSLException {
        ApplicationProtocolConfig apn = new ApplicationProtocolConfig(
                ApplicationProtocolConfig.Protocol.ALPN,
                ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                ApplicationProtocolNames.HTTP_2);

        return SslContextBuilder.forServer(ssc.certificate(), ssc.privateKey())
                .applicationProtocolConfig(apn)
                .build();
    }

    private static class Http2ServerInitializer extends ChannelInitializer<SocketChannel> {
        private final SslContext sslContext;

        public Http2ServerInitializer(SslContext sslContext) {
            this.sslContext = sslContext;
        }

        @Override
        protected void initChannel(SocketChannel ch) throws Exception {
            ChannelPipeline pipeline = ch.pipeline();

            // Add SSL handler for TLS
            pipeline.addLast(sslContext.newHandler(ch.alloc()));

            // HTTP/2 connection handler with vulnerable settings
            Http2FrameCodecBuilder frameCodecBuilder = Http2FrameCodecBuilder.forServer();

            // Vulnerable configuration - standard max concurrent streams
            Http2Settings settings = new Http2Settings();
            settings.maxConcurrentStreams(100L); // Standard limit that can be bypassed
            frameCodecBuilder.initialSettings(settings);

            pipeline.addLast(frameCodecBuilder.build());
            pipeline.addLast(new VulnerableHttp2Handler());
        }
    }

    private static class VulnerableHttp2Handler extends ChannelInboundHandlerAdapter {
        private int streamCount = 0;
        private int resetCount = 0;

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
            if (msg instanceof Http2HeadersFrame) {
                Http2HeadersFrame headersFrame = (Http2HeadersFrame) msg;
                streamCount++;

                System.out.println("[VULN] Received HEADERS on stream " + headersFrame.stream().id());
                System.out.println("[VULN] Active stream count: " + streamCount + " (resets: " + resetCount + ")");

                // Simulate backend processing that continues even after reset
                simulateBackendProcessing(headersFrame.stream().id());

                // Send response if stream is still open
                if (!headersFrame.isEndStream()) {
                    Http2Headers headers = new DefaultHttp2Headers();
                    headers.status("200");
                    headers.set("content-type", "text/plain");

                    ctx.write(new DefaultHttp2HeadersFrame(headers, true)
                            .stream(headersFrame.stream()));
                    ctx.flush();
                }
            } else if (msg instanceof Http2DataFrame) {
                Http2DataFrame dataFrame = (Http2DataFrame) msg;
                System.out.println("[VULN] Received DATA on stream " + dataFrame.stream().id());
            } else if (msg instanceof Http2ResetFrame) {
                Http2ResetFrame resetFrame = (Http2ResetFrame) msg;
                resetCount++;
                streamCount--;
                System.out.println("[VULN] Stream " + resetFrame.stream().id() + " reset (error: " + resetFrame.errorCode() + ")");
                System.out.println("[VULN] Active stream count decreased to: " + streamCount);
                System.out.println("[VULN] Backend may still be processing this stream (resource leak)");
            }

            super.channelRead(ctx, msg);
        }

        private void simulateBackendProcessing(int streamId) {
            // Simulate backend processing that takes time
            // In real vulnerability, this continues even after RST_STREAM
            new Thread(() -> {
                try {
                    Thread.sleep(100); // Simulate processing delay
                    System.out.println("[VULN] Backend processing completed for stream " + streamId);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }).start();
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            System.err.println("[ERROR] Exception in HTTP/2 handler: " + cause.getMessage());
            cause.printStackTrace();
            // DO NOT close connection here - HTTP/2 codec handles stream errors by sending RST_STREAM
            // Only close on connection-level errors (GOAWAY)
            if (!(cause instanceof Http2FrameStreamException)) {
                ctx.close();
            }
        }
    }
}
