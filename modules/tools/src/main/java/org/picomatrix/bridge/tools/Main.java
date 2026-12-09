package org.picomatrix.bridge.tools;

import org.picomatrix.bridge.adapter.*;
import java.io.*;
import java.nio.file.*;
import java.util.zip.*;
import org.json.*;

public final class Main {
    public static void main(String[] args) throws Exception {
        if (args.length == 5 && args[0].equals("apply-vd-recipe")) {
            JSONObject recipe = new JSONObject(Files.readString(Path.of(args[2])));
            JSONObject profile = recipe.getJSONObject("profile");
            byte[] cert = Files.readAllBytes(Path.of(args[3]));
            Path out = Path.of(args[4]);
            Files.createDirectories(out);
            try (ZipFile zip = new ZipFile(args[1])) {
                JSONObject loaderRule = profile.getJSONObject("managedLoaderIntegrity");
                JSONObject storeRule = recipe.getJSONObject("store");
                JSONObject aotRule = recipe.getJSONObject("aot");
                byte[] loader;
                try (InputStream in = zip.getInputStream(zip.getEntry(loaderRule.getString("library")))) {
                    loader = ApkInspector.bounded(in, 16 * 1024 * 1024);
                }
                byte[] routed = ApkRewriter.route(loader, 1, profile.getString("outputPackage"));
                Files.write(out.resolve("loader.so"), routed);
                try (InputStream in = zip.getInputStream(zip.getEntry(storeRule.getString("entry")))) {
                    Files.write(out.resolve("managed-store.so"),
                        IntegrityRecipe.store(ApkInspector.bounded(in, 32 * 1024 * 1024), storeRule, cert, routed, profile.getString("outputPackage")));
                }
                try (InputStream in = zip.getInputStream(zip.getEntry(aotRule.getString("entry")))) {
                    Files.write(out.resolve("mobile-aot.so"), IntegrityRecipe.aot(ApkInspector.bounded(in, 16 * 1024 * 1024), aotRule, cert));
                }
                JSONArray disabledAot = recipe.optJSONArray("disabledAot");
                if (disabledAot != null && disabledAot.length() > 0) {
                    Path disabledDir = out.resolve("disabled-aot");
                    Files.createDirectories(disabledDir);
                    for (int i = 0; i < disabledAot.length(); i++) {
                        JSONObject item = disabledAot.getJSONObject(i);
                        String entry = item.getString("entry");
                        String name = Path.of(entry).getFileName().toString();
                        try (InputStream in = zip.getInputStream(zip.getEntry(entry))) {
                            Files.write(disabledDir.resolve(name), IntegrityRecipe.patchBytes(ApkInspector.bounded(in, 16 * 1024 * 1024), item));
                        }
                    }
                }
            }
            System.out.println(new JSONObject().put("output", out.toString()));
            return;
        }
        if (args.length == 6 && args[0].equals("prepare-embedded-dex")) {
            System.out.println(EmbeddedDex.prepare(Path.of(args[1]), Path.of(args[2]), Path.of(args[3]), Path.of(args[4]), Path.of(args[5])));
            return;
        }
        if (args.length == 3 && args[0].equals("inspect")) {
            Path source = Path.of(args[1]).toRealPath();
            Path output = Path.of(args[2]).toAbsolutePath();
            if (source.equals(output.normalize()) || (Files.exists(output) && Files.isSameFile(source, output)))
                throw new IllegalArgumentException("output cannot replace source");
            JSONObject result = ApkInspector.inspect(source);
            Files.createDirectories(output.getParent());
            Path staging = Files.createTempFile(output.getParent(), output.getFileName() + "-", ".part");
            try {
                Files.writeString(staging, result.toString(2) + "\n", StandardOpenOption.TRUNCATE_EXISTING);
                Files.move(staging, output, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } finally {
                Files.deleteIfExists(staging);
            }
            System.out.println(new JSONObject().put("output", output.toString())
                .put("classes", result.getInt("classCount"))
                .put("matrix", result.getJSONObject("matrix").getBoolean("detected"))
                .put("messages", result.getJSONObject("contracts").getInt("messageCount")));
            return;
        }
        throw new IllegalArgumentException("Usage: matrix-tools inspect input.apk output.json | prepare-embedded-dex ... | apply-vd-recipe ...");
    }
}
