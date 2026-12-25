package ihateads;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.res.AssetManager;
import android.content.res.Configuration;
import android.content.res.Resources;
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
        // Android 12+: ActivityThread.getConfiguration() goes through a ConfigurationController
        // that is only created in attach(); without it every resource load of another package
        // throws a NullPointerException.
        Object controller = fillConfigurationController(at, thread);
        Method getCtx = at.getDeclaredMethod("getSystemContext");
        getCtx.setAccessible(true);
        Context ctx = (Context) getCtx.invoke(thread);
        if (controller != null) {
            fillConfiguration(controller, ctx);
        }
        return ctx;
    }

    private static Object fillConfigurationController(Class<?> at, Object thread) {
        try {
            Class<?> cc = Class.forName("android.app.ConfigurationController");
            Class<?> internal = Class.forName("android.app.ActivityThreadInternal");
            Constructor<?> c = cc.getDeclaredConstructor(internal);
            c.setAccessible(true);
            Object controller = c.newInstance(thread);
            Field f = at.getDeclaredField("mConfigurationController");
            f.setAccessible(true);
            f.set(thread, controller);
            return controller;
        } catch (Throwable t) {
            // Android < 12 has no ConfigurationController.
            return null;
        }
    }

    private static void fillConfiguration(Object controller, Context ctx) {
        Configuration cfg;
        try {
            cfg = new Configuration(ctx.getResources().getConfiguration());
        } catch (Throwable t) {
            cfg = new Configuration(Resources.getSystem().getConfiguration());
        }
        try {
            Method m = controller.getClass().getDeclaredMethod("setConfiguration", Configuration.class);
            m.setAccessible(true);
            m.invoke(controller, cfg);
            return;
        } catch (Throwable ignored) {
            // fall through to the field
        }
        try {
            Field f = controller.getClass().getDeclaredField("mConfiguration");
            f.setAccessible(true);
            f.set(controller, cfg);
        } catch (Throwable t) {
            System.err.println("ihateads-icons: configuration: " + t);
        }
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
        // The app's launcher activity: its icon is what the home screen shows.
        ResolveInfo launcher = null;
        try {
            Intent main = new Intent(Intent.ACTION_MAIN)
                    .addCategory(Intent.CATEGORY_LAUNCHER)
                    .setPackage(pkg);
            List<ResolveInfo> ris = pm.queryIntentActivities(main, MATCH_FLAGS);
            if (ris != null) {
                for (ResolveInfo ri : ris) {
                    if (ri.activityInfo != null) {
                        launcher = ri;
                        break;
                    }
                }
            }
        } catch (Throwable t) {
            System.err.println("ihateads-icons: " + pkg + ": launcher query: " + t);
        }
        Drawable d = null;
        // 1. PackageManager (handles adaptive icons, OEM icon handling, default icon).
        try {
            d = launcher != null ? launcher.activityInfo.loadIcon(pm) : ai.loadIcon(pm);
        } catch (Throwable t) {
            System.err.println("ihateads-icons: " + pkg + ": loadIcon: " + t);
        }
        int res = launcher != null ? launcher.activityInfo.getIconResource() : ai.icon;
        // PackageManager quietly returns the generic default icon when it cannot load the
        // app's resources; the app does declare an icon, so try loading it directly then.
        if (d != null && res != 0 && isDefaultIcon(pm, d)) {
            System.err.println("ihateads-icons: " + pkg + ": got the default icon, loading directly");
            Drawable direct = loadDirect(ai, res);
            if (direct != null) d = direct;
        }
        // 2. Our own Resources for the app's APKs, if the framework path failed.
        if (d == null) {
            d = loadDirect(ai, res);
            if (d == null && ai.icon != 0 && ai.icon != res) {
                d = loadDirect(ai, ai.icon);
            }
        }
        if (d == null) return null;
        return toPng(d, size);
    }

    private static boolean isDefaultIcon(PackageManager pm, Drawable d) {
        try {
            Drawable def = pm.getDefaultActivityIcon();
            return def != null && d.getConstantState() != null
                    && d.getConstantState() == def.getConstantState();
        } catch (Throwable t) {
            return false;
        }
    }

    private static Drawable loadDirect(ApplicationInfo ai, int res) {
        if (res == 0 || ai.sourceDir == null) return null;
        try {
            Constructor<AssetManager> c = AssetManager.class.getDeclaredConstructor();
            c.setAccessible(true);
            AssetManager am = c.newInstance();
            Method add = AssetManager.class.getDeclaredMethod("addAssetPath", String.class);
            add.setAccessible(true);
            add.invoke(am, ai.sourceDir);
            if (ai.splitSourceDirs != null) {
                for (String split : ai.splitSourceDirs) {
                    add.invoke(am, split);
                }
            }
            if (ai.sharedLibraryFiles != null) {
                try {
                    Method addLib = AssetManager.class.getDeclaredMethod("addAssetPathAsSharedLibrary", String.class);
                    addLib.setAccessible(true);
                    for (String lib : ai.sharedLibraryFiles) {
                        if (lib != null && lib.endsWith(".apk")) addLib.invoke(am, lib);
                    }
                } catch (Throwable ignored) {
                    // optional
                }
            }
            Resources sys = Resources.getSystem();
            Resources r = new Resources(am, sys.getDisplayMetrics(), sys.getConfiguration());
            return r.getDrawableForDensity(res, sys.getDisplayMetrics().densityDpi, null);
        } catch (Throwable t) {
            System.err.println("ihateads-icons: " + ai.packageName + ": direct: " + t);
            return null;
        }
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
