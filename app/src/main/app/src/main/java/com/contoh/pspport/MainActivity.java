package com.contoh.pspport;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

public class MainActivity extends Activity {
    private static final int REQ_PICK_ISO = 1001;
    private TextView statusView;

    static {
        System.loadLibrary("c++_shared");
        System.loadLibrary("main");
    }

    private native String nativeOnIsoFd(int fd);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(48, 48, 48, 48);

        statusView = new TextView(this);
        statusView.setText("Pilih file .iso game PSP untuk mulai");
        statusView.setTextColor(0xFFFFFFFF);
        statusView.setTextSize(16f);

        Button pickBtn = new Button(this);
        pickBtn.setText("Impor File .ISO");
        pickBtn.setOnClickListener(v -> {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            startActivityForResult(intent, REQ_PICK_ISO);
        });

        layout.addView(statusView);
        layout.addView(pickBtn);
        setContentView(layout);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK_ISO && resultCode == RESULT_OK && data != null) {
            Uri uri = data.getData();
            try {
                ParcelFileDescriptor pfd = getContentResolver().openFileDescriptor(uri, "r");
                if (pfd != null) {
                    int fd = pfd.detachFd();
                    statusView.setText(nativeOnIsoFd(fd));
                }
            } catch (Exception e) {
                statusView.setText("Gagal membuka ISO: " + e.getMessage());
            }
        }
    }
}
