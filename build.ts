#!/usr/bin/env node
import { build } from "esbuild";
import { Resvg } from "@resvg/resvg-js";
import { mkdirSync, copyFileSync, writeFileSync, rmSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { execFileSync } from "node:child_process";

const ROOT = import.meta.dirname;
const DIST = join(ROOT, "dist");

const args = process.argv.slice(2);
const SOURCEMAP = args.includes("--sourcemap");

interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}

function extractViewBox(svgText: string): Box {
  const match = /viewBox="([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)"/.exec(svgText);
  if (!match) throw new Error("SVG has no viewBox");
  const [, x, y, w, h] = match;
  return { x: Number(x), y: Number(y), w: Number(w), h: Number(h) };
}

function patchFill(svgText: string, color: string): string {
  return svgText.replace(/<svg\b[^>]*>/, (tag) =>
    /\sfill="[^"]*"/.test(tag) ? tag.replace(/\sfill="[^"]*"/, ` fill="${color}"`) : tag.replace("<svg", `<svg fill="${color}"`),
  );
}

function patchViewBox(svgText: string, box: Box): string {
  const viewBoxAttr = `viewBox="${box.x} ${box.y} ${box.w} ${box.h}"`;
  return svgText.replace(/<svg\b[^>]*>/, (tag) => {
    let next = tag.replace(/\swidth="[^"]*"/, "").replace(/\sheight="[^"]*"/, "");
    next = /viewBox="[^"]*"/.test(next) ? next.replace(/viewBox="[^"]*"/, viewBoxAttr) : next.replace("<svg", `<svg ${viewBoxAttr}`);
    return next;
  });
}

function render(svgText: string, pixelSize: number) {
  return new Resvg(svgText, { fitTo: { mode: "width", value: pixelSize } }).render();
}

function computeContentBBox(svgText: string): Box {
  const probeSize = 512;
  const { width, height, pixels } = render(svgText, probeSize);

  let minX = width;
  let minY = height;
  let maxX = -1;
  let maxY = -1;
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const alpha = pixels[(y * width + x) * 4 + 3];
      if (alpha > 10) {
        if (x < minX) minX = x;
        if (x > maxX) maxX = x;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
      }
    }
  }
  if (maxX < minX || maxY < minY) throw new Error("SVG rendered fully transparent");

  const viewBox = extractViewBox(svgText);
  const scaleX = viewBox.w / width;
  const scaleY = viewBox.h / height;
  return {
    x: viewBox.x + minX * scaleX,
    y: viewBox.y + minY * scaleY,
    w: (maxX - minX + 1) * scaleX,
    h: (maxY - minY + 1) * scaleY,
  };
}

function squareWithMargin(bbox: Box, marginRatio: number): Box {
  const side = Math.max(bbox.w, bbox.h) * (1 + marginRatio * 2);
  const cx = bbox.x + bbox.w / 2;
  const cy = bbox.y + bbox.h / 2;
  return { x: cx - side / 2, y: cy - side / 2, w: side, h: side };
}

function renderIconPng(svgPath: string, color: string, size: number): Buffer {
  const original = readFileSync(svgPath, "utf8");
  const colored = patchFill(original, color);
  const cropped = patchViewBox(colored, squareWithMargin(computeContentBBox(colored), 0.04));
  return render(cropped, size).asPng() as Buffer;
}

function buildXpi(manifestVersion: string): void {
  const xpiPath = join(ROOT, `dist/certcheck-${manifestVersion}.xpi`);
  rmSync(xpiPath, { force: true });
  execFileSync("zip", ["-r", xpiPath, "."], { cwd: DIST, stdio: "inherit" });
  console.log(`Built ${relative(ROOT, xpiPath)}`);
}

const ICON_SIZES = [16, 32, 48, 96, 128];
const LOCK_COLOR = "#e7e1f8";
const PQC_COLOR = "#34c759";

async function main(): Promise<void> {
  const manifestPath = join(ROOT, "manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as { version: string };

  rmSync(DIST, { recursive: true, force: true });
  mkdirSync(join(DIST, "icons"), { recursive: true });

  await build({
    entryPoints: [join(ROOT, "src", "background.ts"), join(ROOT, "src", "popup.ts")],
    bundle: true,
    outdir: DIST,
    target: "firefox112",
    format: "iife",
    sourcemap: SOURCEMAP,
    logLevel: "info",
  });

  copyFileSync(manifestPath, join(DIST, "manifest.json"));
  copyFileSync(join(ROOT, "popup.html"), join(DIST, "popup.html"));

  for (const size of ICON_SIZES) {
    writeFileSync(
      join(DIST, "icons", `secure-${size}.png`),
      renderIconPng(join(ROOT, "img", "icon-secure.svg"), LOCK_COLOR, size),
    );
    writeFileSync(
      join(DIST, "icons", `unsecure-${size}.png`),
      renderIconPng(join(ROOT, "img", "secure-broken.svg"), LOCK_COLOR, size),
    );
    writeFileSync(
      join(DIST, "icons", `pqc-${size}.png`),
      renderIconPng(join(ROOT, "img", "icon-secure.svg"), PQC_COLOR, size),
    );
  }

  console.log("Built extension into dist/");

  buildXpi(manifest.version);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
