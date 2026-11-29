import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

const rootDir = dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  base: "/",
  publicDir: "public",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
    cssMinify: true,
    minify: "esbuild",
    rollupOptions: {
      input: {
        main: resolve(rootDir, "index.html"),
        terms: resolve(rootDir, "terms/index.html"),
        abuse: resolve(rootDir, "abuse/index.html"),
      },
    },
  },
});
