package com.vuln;

import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.*;
import io.netty.handler.logging.LogLevel;
import io.netty.handler.logging.LoggingHandler;

/**
 * Netty HTTP server demonstrating CVE-2024-29025
 * HttpPostRequestDecoder OOM vulnerability
 */
public class NettyServerApplication {

    private static final int PORT = 8080;

    public static void main(String[] args) throws Exception {
        System.out.println("[VULN] Netty HttpPostRequestDecoder DoS Demo");
        System.out.println("[VULN] CVE-2024-29025: HttpPostRequestDecoder OOM");
        System.out.println("[VULN] Package: io.netty:netty-codec-http 4.1.100.Final");
        System.out.println("[VULN] Endpoints:");
        System.out.println("[VULN]   GET  / - Health check");
        System.out.println("[VULN]   POST /upload - Multipart form upload (vulnerable)");
        System.out.println("[VULN] Starting server on port " + PORT);

        EventLoopGroup bossGroup = new NioEventLoopGroup(1);
        EventLoopGroup workerGroup = new NioEventLoopGroup();

        try {
            ServerBootstrap b = new ServerBootstrap();
            b.group(bossGroup, workerGroup)
             .channel(NioServerSocketChannel.class)
             .handler(new LoggingHandler(LogLevel.INFO))
             .childHandler(new ChannelInitializer<SocketChannel>() {
                 @Override
                 protected void initChannel(SocketChannel ch) {
                     ChannelPipeline p = ch.pipeline();
                     p.addLast(new HttpServerCodec());
                     // NO HttpObjectAggregator - handle chunks directly
                     // This allows HttpPostRequestDecoder to accumulate unbounded data
                     p.addLast(new VulnerableHttpHandler());
                 }
             });

            Channel ch = b.bind(PORT).sync().channel();
            System.out.println("[VULN] Server started successfully on port " + PORT);
            ch.closeFuture().sync();
        } finally {
            bossGroup.shutdownGracefully();
            workerGroup.shutdownGracefully();
        }
    }
}
