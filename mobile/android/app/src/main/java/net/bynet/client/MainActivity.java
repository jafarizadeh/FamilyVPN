package net.bynet.client;

import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;
import android.text.InputType;
import android.view.*;
import android.widget.*;
import org.json.*;
import com.journeyapps.barcodescanner.*;
import com.google.zxing.integration.android.*;
import net.bynet.bynet.Bynet;
import java.io.*;
import java.util.UUID;
import java.util.concurrent.*;
import java.nio.charset.StandardCharsets;

public final class MainActivity extends Activity {
    private static final int FILE=10, VPN=11;
    private static final ExecutorService io = Executors.newSingleThreadExecutor();
    private final Handler timer = new Handler(Looper.getMainLooper());
    private JSONObject data;
    private Vault vault;
    private LinearLayout body;
    private TextView state, account;
    private Button toggle;
    private boolean busy, refreshing;
    private String tab = "Home", accountId = "", accountText = "";
    private long checked;
    private final Runnable tick = new Runnable() {
        public void run() {
            if (tab.equals("Home") && state != null) {
                state.setText(TunnelService.state);
                toggle.setText(active() ? "Disconnect" : "Connect");
                toggle.setEnabled(!busy && selected()!=null && !TunnelService.state.equals("Connecting"));
                if (autoRefresh() && android.os.SystemClock.elapsedRealtime()-checked >= 30000) refresh();
            }
            timer.postDelayed(this, 1000);
        }
    };
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        go.Seq.setContext(getApplicationContext());
        vault = new Vault(this);
        try { data = vault.load(); render(); }
        catch (Exception e) { TextView error = new TextView(this); error.setText("Secure profile storage could not be opened."); setContentView(error); }
    }
    public void onResume(){ super.onResume(); if(data!=null) timer.post(tick); }
    public void onPause(){ timer.removeCallbacks(tick); super.onPause(); }
    private boolean active(){ return !TunnelService.state.equals("Disconnected"); }
    private boolean autoRefresh(){ return getPreferences(0).getBoolean("refresh",true); }
    private JSONObject selected(){try{return Vault.selected(data);}catch(Exception e){return null;}}
    private void notice(String text){Toast.makeText(this,text,Toast.LENGTH_LONG).show();}
    private int dp(int x){return Math.round(getResources().getDisplayMetrics().density*x);}
    private TextView label(String text,int size){
        TextView v=new TextView(this); v.setTextSize(size); v.setText(text); v.setPadding(0,dp(8),0,dp(8));body.addView(v);return v;
    }
    private Button button(String text,Runnable action){
        Button b=new Button(this);b.setText(text);b.setAllCaps(false);b.setOnClickListener(v->action.run());body.addView(b);return b;
    }
    private void render(){
        ScrollView scroll=new ScrollView(this); body=new LinearLayout(this);body.setOrientation(1);body.setPadding(dp(20),dp(28),dp(20),dp(24));scroll.addView(body);setContentView(scroll);
        label("ByNet",32);
        LinearLayout nav=new LinearLayout(this);body.addView(nav);
        for(String name:new String[]{"Home","Profiles","Settings","Logs"}){
            Button b=new Button(this,null,android.R.attr.borderlessButtonStyle);b.setAllCaps(false);b.setText(name);b.setTextSize(13);b.setPadding(0,0,0,0);
            b.setSelected(tab.equals(name));nav.addView(b,new LinearLayout.LayoutParams(0,dp(50),1));
            b.setOnClickListener(v->{tab=name;render();});
        }
        try {
            switch(tab){
                case "Home":
                    state=label(TunnelService.state,25);
                    JSONObject p=selected(); label(p==null?"Import a profile to begin.":p.getString("name"),18);
                    toggle=button(active()?"Disconnect":"Connect",this::connect);
                    toggle.setEnabled(!busy && p!=null && !TunnelService.state.equals("Connecting"));
                    if(p!=null){
                        label("Account",21);
                        if(p.optString("url").isEmpty()) label("File profile. Account usage and expiry are unavailable.",16);
                        else {
                            account=label(accountId.equals(p.getString("id"))?accountText:"Account status has not been checked.",16);
                            button("Refresh account",this::refresh);
                        }
                    } break;
                case "Profiles":
                    JSONArray profiles=data.getJSONArray("profiles");
                    for(int i=0;i<profiles.length();i++){
                        JSONObject item=profiles.getJSONObject(i);
                        String name=item.getString("name"), id=item.getString("id");
                        button((id.equals(data.optString("selected"))?"✓  ":"")+name,()->{
                            if(active()||busy){notice("Disconnect before switching profiles.");return;}
                            try{data.put("selected",id);vault.save(data);resetAccount();render();}catch(Exception e){reloadError();}
                        });
                    }
                    button("Import subscription URL",()->askURL(""));
                    button("Scan subscription QR",()->{
                        if(busy)return;
                        new IntentIntegrator(this).setDesiredBarcodeFormats(IntentIntegrator.QR_CODE).setPrompt("Scan a ByNet subscription")
                            .setBeepEnabled(false).setBarcodeImageEnabled(false).initiateScan();
                    });
                    button("Import JSON file",()->{
                        if(busy)return;
                        Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE);
                        startActivityForResult(i,FILE);
                    });
                    if(selected()!=null) button("Remove selected profile",this::removeProfile);
                    break;
                case "Settings":
                    CheckBox box=new CheckBox(this);box.setText("Refresh account every 30 seconds on Home");box.setChecked(autoRefresh());
                    box.setOnCheckedChangeListener((b,on)->getPreferences(0).edit().putBoolean("refresh",on).apply());body.addView(box);
                    label("ByNet 0.1.0 · sing-box 1.14.7",16);
                    button("Open-source notices",()->{
                        try(InputStream in=getAssets().open("NOTICE")){new AlertDialog.Builder(this).setTitle("Licenses").setMessage(new String(bounded(in,131072),StandardCharsets.UTF_8)).setPositiveButton("Close",null).show();}
                        catch(Exception e){notice("Notices unavailable.");}
                    });break;
                case "Logs":
                    String history=TunnelService.history();label(history.isEmpty()?"No session events yet.":history,16);button("Refresh",this::render);break;
            }
        } catch(Exception e){notice("Unable to display the selected profile.");}
    }
    private void resetAccount(){accountId="";accountText="";checked=-30000;}
    private void reloadError(){try{data=vault.load();render();}catch(Exception ignored){}notice("Secure profile storage unavailable.");}
    private void askURL(String initial){
        if(busy)return;
        EditText text=new EditText(this);text.setSingleLine(true);text.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        text.setAutofillHints((String[])null);text.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        text.setHint("https://…/s/…/profile.json");text.setText(initial);
        new AlertDialog.Builder(this).setTitle("Import subscription").setView(text).setNegativeButton("Cancel",null)
            .setPositiveButton("Import",(d,w)->{String url=text.getText().toString().trim();text.setText("");importProfile(url,null);}).show();
    }
    static byte[] bounded(InputStream in,int max)throws IOException{
        ByteArrayOutputStream result=new ByteArrayOutputStream();byte[] part=new byte[8192];int n;
        while((n=in.read(part))!=-1){if(result.size()+n>max)throw new IOException();result.write(part,0,n);}return result.toByteArray();
    }
    private void importProfile(String url,Uri file){
        if(busy||active()){notice("Disconnect before importing a profile.");return;}
        if(data.optJSONArray("profiles").length()>=8){notice("Remove a profile before importing another.");return;}
        busy=true;
        io.execute(()->{
            try {
                String config;
                if(file!=null){
                    if(!ContentResolver.SCHEME_CONTENT.equals(file.getScheme()))throw new IOException();
                    try(InputStream in=getContentResolver().openInputStream(file)){config=Bynet.validate(new String(bounded(in,(int)Bynet.MaxProfileBytes),StandardCharsets.UTF_8));}
                } else config=Bynet.downloadProfile(url);
                final String ready=config;
                runOnUiThread(()->{
                    busy=false;if(isDestroyed())return;
                    EditText name=new EditText(this);name.setSingleLine(true);name.setText("Profile "+(data.optJSONArray("profiles").length()+1));
                    new AlertDialog.Builder(this).setTitle("Profile name").setView(name).setNegativeButton("Cancel",null).setPositiveButton("Save",(d,w)->{
                        String display=name.getText().toString().trim(); if(display.isEmpty()||display.length()>60){notice("Use a name of 1–60 characters.");return;}
                        try{
                            String id=UUID.randomUUID().toString();
                            data.getJSONArray("profiles").put(new JSONObject().put("id",id).put("name",display).put("config",ready).put("url",url));
                            data.put("selected",id);vault.save(data);resetAccount();tab="Home";render();refresh();
                        }catch(Exception e){reloadError();}
                    }).show();
                });
            }catch(Exception e){runOnUiThread(()->{busy=false;if(!isDestroyed())notice("Import failed. Check the HTTPS subscription or mobile JSON file.");});}
        });
    }
    private void removeProfile(){
        if(active()||busy){notice("Disconnect before removing profiles.");return;}
        new AlertDialog.Builder(this).setMessage("Remove this profile from ByNet?").setNegativeButton("Cancel",null).setPositiveButton("Remove",(d,w)->{
            try{JSONArray a=data.getJSONArray("profiles");for(int i=0;i<a.length();i++)if(a.getJSONObject(i).getString("id").equals(data.getString("selected"))){a.remove(i);break;}
                data.put("selected",a.length()==0?"":a.getJSONObject(0).getString("id"));vault.save(data);resetAccount();render();}
            catch(Exception e){reloadError();}
        }).show();
    }
    private void connect(){
        if(active()){startService(new Intent(this,TunnelService.class).setAction("stop"));return;}
        if(selected()==null||busy)return;
        Intent consent=VpnService.prepare(this);
        if(consent!=null)startActivityForResult(consent,VPN);else startForegroundService(new Intent(this,TunnelService.class));
    }
    @Override protected void onActivityResult(int request,int result,Intent intent){
        super.onActivityResult(request,result,intent);
        IntentResult scan=IntentIntegrator.parseActivityResult(request,result,intent);
        if(scan!=null){if(scan.getContents()!=null)askURL(scan.getContents());return;}
        if(result!=RESULT_OK)return;
        if(request==VPN)startForegroundService(new Intent(this,TunnelService.class));
        if(request==FILE&&intent!=null&&intent.getData()!=null)importProfile("",intent.getData());
    }
    private void refresh(){
        JSONObject p=selected();
        if(p==null || p.optString("url").isEmpty() || refreshing)return;
        String id=p.optString("id"),url=p.optString("url");refreshing=true;checked=android.os.SystemClock.elapsedRealtime();
        io.execute(()->{
            String result;
            try{
                JSONObject s=new JSONObject(Bynet.account(url));
                String quota=s.isNull("quota_bytes")?"Unlimited":android.text.format.Formatter.formatFileSize(this,s.getLong("quota_bytes"));
                String expiry=s.isNull("expires_at")?(s.isNull("validity_seconds")?"No deadline":"Starts with first traffic"):s.getString("expires_at");
                result=s.getString("status")+" · "+android.text.format.Formatter.formatFileSize(this,s.getLong("used_bytes"))+" used\nQuota: "+quota+"\nExpiry: "+expiry+"\nChecked "+java.time.LocalTime.now().withNano(0);
            }catch(Exception e){result="Account unavailable. Check your connection or subscription.";}
            String text=result;runOnUiThread(()->{refreshing=false;if(isDestroyed()||selected()==null||!id.equals(selected().optString("id")))return;
                accountId=id;accountText=text;if(tab.equals("Home")&&account!=null)account.setText(text);});
        });
    }
}
