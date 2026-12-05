package net.bynet.client;

import android.app.*;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.*;
import android.os.*;
import java.net.NetworkInterface;
import java.util.ArrayDeque;
import java.util.concurrent.*;
import net.bynet.bynet.*;
import org.json.*;

public final class TunnelService extends VpnService implements Host {
    static volatile String state = "Disconnected";
    static volatile String activeId = "";
    private static final ArrayDeque<String> events = new ArrayDeque<>();
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private ParcelFileDescriptor tunnel;
    private Session session;
    private ConnectivityManager.NetworkCallback callback;
    private volatile Network underlying;
    static synchronized void event(String message) {
        if (events.size() == 40) events.removeFirst();
        events.addLast(java.time.LocalTime.now().withNano(0) + "  " + message);
    }
    static synchronized String history() { return String.join("\n", events); }
    private void mark(String next) { state = next; event(next); }
    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent == null || "stop".equals(intent.getAction())) {
            worker.execute(() -> { closeTunnel(); stopSelfResult(id); });
            return START_NOT_STICKY;
        }
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel("vpn", "VPN", NotificationManager.IMPORTANCE_LOW));
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
            PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification notification = new Notification.Builder(this,"vpn").setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("ByNet VPN").setContentText("Tap to manage the tunnel").setContentIntent(open).setOngoing(true).build();
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        else startForeground(1, notification);
        worker.execute(() -> {
            if (session != null) return;
            mark("Connecting");
            try {
                JSONObject selected = Vault.selected(new Vault(this).load());
                if (selected == null || prepare(this) != null) throw new IllegalStateException();
                session = Bynet.start(selected.getString("config"), this);
                if (tunnel == null) throw new IllegalStateException();
                activeId = selected.getString("id");
                mark("Tunnel active");
            } catch (Exception failure) {
                closeTunnel(); event("VPN start failed"); stopSelfResult(id);
            }
        });
        return START_NOT_STICKY;
    }
    private void closeTunnel() {
        if (session != null) { session.stop(); session = null; }
        stopMonitor();
        if (tunnel != null) { try { tunnel.close(); } catch (Exception ignored) {} tunnel = null; }
        activeId = "";
        if (!state.equals("Disconnected")) mark("Disconnected");
    }
    @Override public int openTun(String json) throws Exception {
        if (prepare(this) != null) throw new IllegalStateException();
        JSONObject settings = new JSONObject(json);
        Builder builder = new Builder().setSession("ByNet").setMtu(settings.getInt("MTU"));
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false);
        for (String family : new String[]{"V4", "V6"}) {
            JSONArray addrs = settings.getJSONArray(family);
            for (int i = 0; i < addrs.length(); i++) {
                JSONObject addr = addrs.getJSONObject(i);
                builder.addAddress(addr.getString("IP"), addr.getInt("Prefix"));
            }
        }
        builder.addRoute("0.0.0.0",0).addRoute("::",0);
        JSONArray dns = settings.getJSONArray("DNS");
        for (int i=0; i<dns.length(); i++) builder.addDnsServer(dns.getString(i));
        if (underlying != null) builder.setUnderlyingNetworks(new Network[]{underlying});
        tunnel = builder.establish();
        if (tunnel == null) throw new IllegalStateException();
        return tunnel.getFd();
    }
    // VpnService.protect(int) implements Host.protect. The Go adapter fails
    // closed if Android refuses to exempt an engine socket from this VPN.
    @Override public void startMonitor(Updates updates) throws Exception {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        CountDownLatch first = new CountDownLatch(1);
        callback = new ConnectivityManager.NetworkCallback() {
            private void publish(Network network) {
                try {
                    LinkProperties link = cm.getLinkProperties(network);
                    NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                    if (link == null || caps == null || link.getInterfaceName() == null) return;
                    NetworkInterface iface = NetworkInterface.getByName(link.getInterfaceName());
                    if (iface == null) return;
                    underlying = network;
                    setUnderlyingNetworks(new Network[]{network});
                    updates.network(iface.getName(), iface.getIndex(), !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED), false);
                    first.countDown();
                } catch (Exception ignored) {}
            }
            @Override public void onAvailable(Network n) { publish(n); }
            @Override public void onLinkPropertiesChanged(Network n, LinkProperties l) { publish(n); }
            @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities c) { publish(n); }
            @Override public void onLost(Network n) {
                if (n.equals(underlying)) { underlying = null; setUnderlyingNetworks(null); updates.network("", -1, false, false); }
            }
        };
        cm.requestNetwork(new NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), callback);
        if (!first.await(6, TimeUnit.SECONDS)) { stopMonitor(); throw new IllegalStateException("Network unavailable"); }
    }
    @Override public void stopMonitor() {
        if (callback != null) {
            try { getSystemService(ConnectivityManager.class).unregisterNetworkCallback(callback); } catch (RuntimeException ignored) {}
            callback = null;
        }
        underlying = null;
    }
    @Override public void onRevoke() { worker.execute(() -> { closeTunnel(); stopSelf(); }); }
    @Override public void onDestroy() {
        worker.execute(this::closeTunnel); worker.shutdown(); super.onDestroy();
    }
}
