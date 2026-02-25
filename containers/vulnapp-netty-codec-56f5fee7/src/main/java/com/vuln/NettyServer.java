package com.vuln;

import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.*;

/**
 * Vulnerable Netty HTTP server for CVE-2019-16869 testing.
 * Uses Netty 4.1.41.Final which has the splitHeader whitespace bug.
 */
public class NettyServer {
    private static final int PORT = 8080;

    public static void main(String[] args) throws Exception {
        EventLoopGroup bossGroup = new NioEventLoopGroup(1);
        EventLoopGroup workerGroup = new NioEventLoopGroup();
        try {
            ServerBootstrap b = new ServerBootstrap();
            b.group(bossGroup, workerGroup)
             .channel(NioServerSocketChannel.class)
             .childHandler(new ChannelInitializer<SocketChannel>() {
                 @Override
                 public void initChannel(SocketChannel ch) {
                     ChannelPipeline p = ch.pipeline();
                     // HttpServerCodec uses HttpRequestDecoder internally
                     // which contains the vulnerable splitHeader method
                     p.addLast(new HttpServerCodec());
                     p.addLast(new HttpObjectAggregator(65536));
                     p.addLast(new HttpServerHandler());
                 }
             });

            Channel ch = b.bind(PORT).sync().channel();
            System.out.println("Netty HTTP server started on port " + PORT);
            System.out.println("Netty version: 4.1.41.Final (VULNERABLE to CVE-2019-16869)");
            System.out.println("Vulnerability: HttpObjectDecoder.splitHeader() accepts whitespace before colon");
            ch.closeFuture().sync();
        } finally {
            bossGroup.shutdownGracefully();
            workerGroup.shutdownGracefully();
        }
    }
}
