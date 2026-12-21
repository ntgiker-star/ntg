package com.contoh.pspport;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

public class MainActivity extends Activity {
    private static final int REQ_PICK_ISO = 1001;
    private TextView statusView;
    private Button pickBtn;
    private Button copyBtn;
    private boolean libLoaded = false;

    private native String nativeOnIsoFd(int fd);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(24, 16, 24, 16);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);

        pickBtn = new Button(this);
        pickBtn.setText("Impor File .ISO");
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(
            0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);

        copyBtn = new Button(this);
        copyBtn.setText("Salin Hasil");
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp2.leftMargin = 12;

        btnRow.addView(pickBtn, lp1);
        btnRow.addView(copyBtn, lp2);

        ScrollView scroll = new ScrollView(this);
        LinearLayout.LayoutParams scrollParams = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        scrollParams.topMargin = 12;

        statusView = new TextView(this);
        statusView.setTextColor(0xFFFFFFFF);
        statusView.setTextSize(11.5f);
        statusView.setTypeface(Typeface.MONOSPACE);
        statusView.setTextIsSelectable(true);
        statusView.setPadding(0, 0, 0, 48);

        try {
            System.loadLibrary("c++_shared");
            System.loadLibrary("main");
            libLoaded = true;
            statusView.setText("Pilih file .iso untuk inspeksi USRDIR/MODULES + Boot Trace.");
        } catch (Throwable t) {
            statusView.setText("Gagal load library: " + t.toString());
        }

        pickBtn.setEnabled(libLoaded);
        pickBtn.setOnClickListener(v -> {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            startActivityForResult(intent, REQ_PICK_ISO);
        });

        copyBtn.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("PSPPort", statusView.getText()));
                Toast.makeText(this, "Hasil disalin!", Toast.LENGTH_SHORT).show();
            }
        });

        scroll.addView(statusView);
        layout.addView(btnRow);
        layout.addView(scroll, scrollParams);
        setContentView(layout);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK_ISO && resultCode == RESULT_OK && data != null && libLoaded) {
            Uri uri = data.getData();
            try {
                ParcelFileDescriptor pfd = getContentResolver().openFileDescriptor(uri, "r");
                if (pfd != null) {
                    int fd = pfd.detachFd();
                    pickBtn.setEnabled(false);
                    statusView.setText("Memuat EBOOT.BIN ke RAM virtual & menjalankan Boot Trace...");
                    new Thread(() -> {
                        String result;
                        try {
                            result = nativeOnIsoFd(fd);
                        } catch (Throwable t) {
                            result = "Error native: " + t.toString();
                        }
                        String finalResult = result;
                        runOnUiThread(() -> {
                            statusView.setText(finalResult);
                            pickBtn.setEnabled(true);
                        });
                    }).start();
                }
            } catch (Throwable t) {
                statusView.setText("Gagal membuka ISO: " + t.toString());
            }
        }
    }
}
