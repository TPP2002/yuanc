package com.yuanc.client.ipc;

import com.yuanc.client.ipc.ITunnelCallback;

interface ITunnel {
    String snapshot();
    void register(ITunnelCallback callback);
    oneway void unregister(ITunnelCallback callback);
    oneway void disconnect();
    oneway void refreshProtection();
}
