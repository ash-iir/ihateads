package ihateads;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.Drawable;
import android.os.Looper;

import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;

/**
 * App icon helper for the IHateAds WebUI (issue #25).
 *
 * Started by ihateadsd as root:
 *   CLASSPATH=/data/adb/modules/ihateads/bin/ihateads-icons.jar \
 *     app_process /system/bin ihateads.IconDump
 *
 * Asks Android's PackageManager for the same launcher icon the home screen shows
 * (adaptive icons with the system mask, vector drawables, obfuscated resource names,
 * split APKs, OEM icon handling) and renders it to PNG.
 *
 * Protocol (stdout is binary, nothing else is ever written to it):
 *   on start  -> "IHAI1\n" once the PackageManager is reachable
 *   stdin     <- one request per line: "<package> [size]"
 *   stdout    -> 4-byte big-endian length, then that many PNG bytes (length 0 = no icon)
 * The helper exits when stdin closes.
 */
public final class IconDump {
    private static final int DEFAULT_SIZE = 192;
    private static final int MIN_SIZE = 48;
    private static final int MAX_SIZE = 512;
    // PackageManager.MATCH_DISABLED_COMPONENTS | MATCH_DISABLED_UNTIL_USED_COMPONENTS |
    // MATCH_UNINSTALLED_PACKAGES (apps that only exist in a work profile / clone user).
    private static final int MATCH_FLAGS = 0x00000200 | 0x00008000 | 0x00002000;

    private IconDump() {}

    public static void main(String[] args) {
        DataOutputStream out = new DataOutputStream(
                new BufferedOutputStream(new FileOutputStream(FileDescriptor.out), 1 << 16));
        // Framework code must never write text into the binary protocol stream.
        System.setOut(System.err);
        PackageManager pm;
        try {
            pm = systemContext().getPackageManager();
            if (pm == null) throw new IllegalStateException("no PackageManager");
            out.write("IHAI1\n".getBytes("US-ASCII"));
            out.flush();
        } catch (Throwable t) {
            System.err.println("ihateads-icons: init failed: " + t);
            System.exit(2);
            return;
        }
        try {
            BufferedReader in = new BufferedReader(new InputStreamReader(System.in, "UTF-8"));
            String line;
            while ((line = in.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) continue;
                String[] parts = line.split("\\s+");
                int size = DEFAULT_SIZE;
                if (parts.length > 1) {
                    try {
                        size = Math.max(MIN_SIZE, Math.min(MAX_SIZE, Integer.parseInt(parts[1])));
                    } catch (NumberFormatException ignored) {
                        // keep the default
                    }
                }
                byte[] png = null;
                try {
                    png = render(pm, parts[0], size);
                } catch (Throwable t) {
                    System.err.println("ihateads-icons: " + parts[0] + ": " + t);
                }
                if (png == null) {
                    out.writeInt(0);
                } else {
                    out.writeInt(png.length);
                    out.write(png);
                }
                out.flush();
            }
        } catch (Throwable t) {
            System.err.println("ihateads-icons: " + t);
        }
        System.exit(0);
    }

    /** System context without attaching to system_server (same approach as scrcpy). */
    private static Context systemContext() throws Exception {
        if (Looper.getMainLooper() == null) {
            Looper.prepareMainLooper();
        }
        Class<?> at = Class.forName("android.app.ActivityThread");
        Constructor<?> ctor = at.getDeclaredConstructor();
        ctor.setAccessible(true);
        Object thread = ctor.newInstance();
        Field cur = at.getDeclaredField("sCurrentActivityThread");
        cur.setAccessible(true);
        cur.set(null, thread);
        Method getCtx = at.getDeclaredMethod("getSystemContext");
        getCtx.setAccessible(true);
        return (Context) getCtx.invoke(thread);
    }

    static boolean validPackage(String pkg) {
        if (pkg == null || pkg.isEmpty() || pkg.length() > 255) return false;
        for (int i = 0; i < pkg.length(); i++) {
            char c = pkg.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '.' || c == '_' || c == '-';
            if (!ok) return false;
        }
        return true;
    }

    private static byte[] render(PackageManager pm, String pkg, int size) throws Exception {
        if (!validPackage(pkg)) return null;
        ApplicationInfo ai;
        try {
            ai = pm.getApplicationInfo(pkg, MATCH_FLAGS);
        } catch (PackageManager.NameNotFoundException e) {
            return null;
        }
        Drawable d = null;
        // 1. The icon of the app's launcher activity: what the home screen shows.
        try {
            Intent launcher = new Intent(Intent.ACTION_MAIN)
                    .addCategory(Intent.CATEGORY_LAUNCHER)
                    .setPackage(pkg);
            List<ResolveInfo> ris = pm.queryIntentActivities(launcher, MATCH_FLAGS);
            if (ris != null) {
                for (ResolveInfo ri : ris) {
                    if (ri.activityInfo == null) continue;
                    d = ri.activityInfo.loadIcon(pm);
                    if (d != null) break;
                }
            }
        } catch (Throwable t) {
            System.err.println("ihateads-icons: " + pkg + ": activity icon: " + t);
            d = null;
        }
        // 2. The application icon (system default icon when the app has none).
        if (d == null) {
            d = ai.loadIcon(pm);
        }
        if (d == null) return null;
        return toPng(d, size);
    }

    private static byte[] toPng(Drawable d, int size) {
        Bitmap bmp = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888);
        try {
            Canvas canvas = new Canvas(bmp);
            int iw = d.getIntrinsicWidth();
            int ih = d.getIntrinsicHeight();
            int left = 0, top = 0, right = size, bottom = size;
            // Keep the aspect ratio of non-square raster icons (centered).
            if (iw > 0 && ih > 0 && iw != ih) {
                if (iw > ih) {
                    int h = Math.max(1, Math.round(size * (ih / (float) iw)));
                    top = (size - h) / 2;
                    bottom = top + h;
                } else {
                    int w = Math.max(1, Math.round(size * (iw / (float) ih)));
                    left = (size - w) / 2;
                    right = left + w;
                }
            }
            d.setBounds(left, top, right, bottom);
            d.draw(canvas);
            ByteArrayOutputStream bo = new ByteArrayOutputStream(32 * 1024);
            if (!bmp.compress(Bitmap.CompressFormat.PNG, 100, bo)) return null;
            return bo.toByteArray();
        } finally {
            bmp.recycle();
        }
    }
}
