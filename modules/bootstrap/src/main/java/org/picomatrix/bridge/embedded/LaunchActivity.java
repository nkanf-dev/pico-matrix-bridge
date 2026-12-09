package org.picomatrix.bridge.embedded;

import android.app.Activity;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.ContentObserver;
import android.graphics.Color;
import android.net.Uri;
import android.os.*;
import android.view.Window;
import android.view.WindowManager;
import android.widget.*;
import java.util.concurrent.*;
import org.json.JSONObject;

/** Restores login or shows the in-app sign-in before the original activity. */
public final class LaunchActivity extends Activity {
    private static final String CHANNEL_ID="matrix_bridge_signin";
    private static final int NOTIFICATION_ID=1001;
    private static final long UNDRAWN_FALLBACK_DELAY_MS=2000L;
    private final ExecutorService work=Executors.newSingleThreadExecutor();
    private final Handler main=new Handler(Looper.getMainLooper());
    private LinearLayout root;
    private TextView status;
    private Button retry,signIn;
    private AutoCloseable login;
    private boolean checking,launched,checkAgain,rendered,paused,fallbackScheduled,fallbackTriggered,frameListenerRegistered;
    private final ContentObserver changed=new ContentObserver(main) {
        @Override public void onChange(boolean self) { check(); }
    };
    private final Runnable undrawnFallback=this::fallbackIfUndrawn;
    private final Window.OnFrameMetricsAvailableListener frameListener=(window,frameMetrics,dropCount)->{
        if(!rendered) {
            rendered=true;
            fallbackScheduled=false;
            main.removeCallbacks(undrawnFallback);
        }
    };
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE | WindowManager.LayoutParams.FLAG_HARDWARE_ACCELERATED);
        root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(48,40,48,40);root.setBackgroundColor(Color.rgb(243,241,232));
        TextView title=new TextView(this);title.setText(getApplicationInfo().loadLabel(getPackageManager()));title.setTextSize(26);title.setTextColor(Color.rgb(25,27,24));root.addView(title);
        status=new TextView(this);status.setText("正在登录…");status.setTextSize(18);status.setPadding(0,24,0,24);root.addView(status);setContentView(root);
        retry=new Button(this);retry.setText("重试");retry.setVisibility(android.view.View.GONE);retry.setOnClickListener(v->check());root.addView(retry);
        signIn=new Button(this);signIn.setText("重新登录");signIn.setVisibility(android.view.View.GONE);signIn.setOnClickListener(v->showLogin());root.addView(signIn);
        try {
            getWindow().addOnFrameMetricsAvailableListener(frameListener,main);
            frameListenerRegistered=true;
        } catch(Exception ignored) {}
        getContentResolver().registerContentObserver(Uri.parse("content://"+getPackageName()+".matrix.provision"),false,changed);
    }
    @Override protected void onResume() {
        super.onResume();
        paused=false;
        check();
    }
    @Override protected void onPause() {
        paused=true;
        fallbackScheduled=false;
        main.removeCallbacks(undrawnFallback);
        super.onPause();
    }
    private void showLogin() {
        android.util.Log.i("MatrixBridge","launcher path=showLogin rendered="+rendered);
        if(login==null) {
            try {login=EmbeddedRuntime.login(this,this::check);}
            catch(Exception e) {showRetry();return;}
        }
        scheduleFallbackIfUndrawn();
    }
    private void showRetry() {
        android.util.Log.i("MatrixBridge","launcher path=showRetry rendered="+rendered);
        if(login!=null) {try {login.close();}catch(Exception ignored) {}login=null;}
        setContentView(root);status.setText("暂时无法登录，请重试。");
        retry.setVisibility(android.view.View.VISIBLE);signIn.setVisibility(android.view.View.VISIBLE);
        scheduleFallbackIfUndrawn();
    }
    private void scheduleFallbackIfUndrawn() {
        if(rendered || launched || paused || fallbackScheduled || fallbackTriggered) return;
        fallbackScheduled=true;
        main.postDelayed(undrawnFallback,UNDRAWN_FALLBACK_DELAY_MS);
    }
    private void fallbackIfUndrawn() {
        fallbackScheduled=false;
        if(rendered || launched || paused || fallbackTriggered || isDestroyed() || isFinishing()) return;
        fallbackTriggered=true;
        android.util.Log.w("MatrixBridge","launcher 2D frame skipped; falling back to host sign-in");
        Intent hostIntent=verifiedHostLaunchIntent();
        boolean notified=notifyHostSignIn(hostIntent);
        if(!notified || hostIntent==null) {
            try { Toast.makeText(getApplicationContext(),"请打开安装器完成 PICO 账号登录。",Toast.LENGTH_LONG).show(); }
            catch(Exception ignored) {}
        }
        if(hostIntent!=null) {
            try {
                startActivity(hostIntent);
                android.util.Log.i("MatrixBridge","launcher opened verified host for sign-in");
            } catch(Exception e) {
                android.util.Log.w("MatrixBridge","launcher could not open host: "+e.getClass().getSimpleName());
            }
        }
        finish();
    }
    private Intent verifiedHostLaunchIntent() {
        try {
            JSONObject config=EmbeddedRuntime.config(this);
            String host=config.getString("provisionerPackage");
            String signer=config.getString("provisionerSignerSha256");
            if(!EmbeddedRuntime.verifyHost(this,host,signer)) return null;
            Intent intent=getPackageManager().getLaunchIntentForPackage(host);
            return intent==null?null:intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        } catch(Exception e) {
            android.util.Log.w("MatrixBridge","launcher host lookup failed: "+e.getClass().getSimpleName());
            return null;
        }
    }
    private boolean notifyHostSignIn(Intent hostIntent) {
        try {
            if(Build.VERSION.SDK_INT>=33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS")!=PackageManager.PERMISSION_GRANTED) return false;
            NotificationManager manager=getSystemService(NotificationManager.class);
            if(manager==null) return false;
            manager.createNotificationChannel(new NotificationChannel(CHANNEL_ID,"账号登录提示",NotificationManager.IMPORTANCE_HIGH));
            CharSequence appLabel=getApplicationInfo().loadLabel(getPackageManager());
            int icon=getApplicationInfo().icon!=0?getApplicationInfo().icon:android.R.drawable.ic_dialog_info;
            Notification.Builder builder=new Notification.Builder(this,CHANNEL_ID)
                .setSmallIcon(icon)
                .setContentTitle(appLabel)
                .setContentText("当前系统无法显示内置登录页，请打开安装器完成 PICO 账号登录。")
                .setAutoCancel(true);
            if(hostIntent!=null) {
                builder.setContentIntent(PendingIntent.getActivity(this,0,hostIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE));
            }
            manager.notify(NOTIFICATION_ID,builder.build());
            return true;
        } catch(Exception e) {
            android.util.Log.w("MatrixBridge","launcher notification unavailable: "+e.getClass().getSimpleName());
            return false;
        }
    }
    private void check() {
        if(launched || isDestroyed()) return;
        if(checking) {checkAgain=true;return;}checking=true;
        retry.setEnabled(false);signIn.setEnabled(false);status.setText("正在登录…");
        work.execute(()->{
            boolean ready=false,failed=false;String activity=null;
            try {ready=EmbeddedRuntime.ready(this);activity=EmbeddedRuntime.config(this).getString("launchActivity");}
            catch(Exception e) {failed=true;android.util.Log.w("MatrixBridge","embedded account startup: "+e.getClass().getSimpleName());}
            boolean available=ready,error=failed;String target=activity;
            runOnUiThread(()->{checking=false;if(isDestroyed() || launched)return;
                retry.setEnabled(true);signIn.setEnabled(true);
                android.util.Log.i("MatrixBridge","launcher check ready="+available+" error="+error);
                if(available) {
                    launched=true;
                    main.removeCallbacks(undrawnFallback);
                    android.util.Log.i("MatrixBridge","launcher starting target activity");
                    startActivity(new Intent().setClassName(getPackageName(),target));
                    finish();
                } else if(error) showRetry();
                else showLogin();
                if(checkAgain) {checkAgain=false;check();}
            });
        });
    }
    @Override protected void onDestroy() {
        main.removeCallbacks(undrawnFallback);
        if(frameListenerRegistered) {
            frameListenerRegistered=false;
            try { getWindow().removeOnFrameMetricsAvailableListener(frameListener); }
            catch(IllegalArgumentException ignored) {}
        }
        getContentResolver().unregisterContentObserver(changed);work.shutdown();
        if(login!=null) try {login.close();}catch(Exception ignored) { }
        super.onDestroy();
    }
}
