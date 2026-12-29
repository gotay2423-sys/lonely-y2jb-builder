/*
 * Lonely YouTube (Y2JB) Builder — 100% Client-Side ELF & ZIP Packer
 *
 * 1. Packs selected payloads + autoload.txt + download0.dat.gz into an LNYB0001
 *    binary bundle with CRC32 checksums.
 * 2. Appends a 5th PT_LOAD segment to assets/lonely_y2jb_stub.elf and patches
 *    its LNYBANC1 anchor (bundle_vaddr, bundle_size) -> standalone PS5 .elf!
 * 3. Builds a .zip using zero-CPU raw-DEFLATE pass-through from download0.dat.gz
 *    so 322 MiB download0.dat stays ~1.7 MiB in RAM and extracts natively on iOS/PC.
 */

const enc = new TextEncoder();

// ---- CRC32 (IEEE 802.3, matches stub/gzip_inflate.c) ----
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[i] = c >>> 0;
}
export function crc32(bytes) {
  let c = 0xFFFFFFFF;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
  return (~c) >>> 0;
}

function alignUp(val, align) {
  const r = val % align;
  return r === 0 ? val : val + (align - r);
}

// ---- Parse RFC 1952 gzip header/trailer for raw-DEFLATE ZIP pass-through ----
export function parseGzipStream(gz) {
  if (gz.length < 18 || gz[0] !== 0x1F || gz[1] !== 0x8B || gz[2] !== 8) {
    throw new Error("Invalid gzip stream (download0.dat.gz)");
  }
  const flg = gz[3];
  let pos = 10;
  if (flg & 4) pos += 2 + (gz[pos] | (gz[pos + 1] << 8));
  if (flg & 8) { while (pos < gz.length && gz[pos] !== 0) pos++; pos++; }
  if (flg & 16) { while (pos < gz.length && gz[pos] !== 0) pos++; pos++; }
  if (flg & 2) pos += 2;
  const dv = new DataView(gz.buffer, gz.byteOffset + gz.byteLength - 8, 8);
  return {
    deflateData: gz.subarray(pos, gz.length - 8),
    crc: dv.getUint32(0, true),
    uncompressedSize: dv.getUint32(4, true),
  };
}

// ---- Build LNYB0001 binary bundle (matches stub/main.c structs exactly) ----
export function packLnybBundle({ regionId, download0Gz, autoloadBytes, payloads }) {
  // lnyb_header_t: magic[8] + target_region[16] + 8 * uint32 = 56 bytes
  const HEADER_SIZE = 56;
  // lnyb_payload_t: filename[64] + 4 * uint32 = 80 bytes
  const ENTRY_SIZE = 80;
  let cursor = alignUp(HEADER_SIZE + payloads.length * ENTRY_SIZE, 16);

  const autoloadOff = cursor;
  cursor = alignUp(cursor + autoloadBytes.length, 16);

  const download0Off = download0Gz ? cursor : 0;
  const download0Len = download0Gz ? download0Gz.length : 0;
  if (download0Gz) cursor = alignUp(cursor + download0Gz.length, 16);

  const entryMeta = payloads.map((p) => {
    const off = cursor;
    cursor = alignUp(cursor + p.bytes.length, 16);
    return { filename: p.filename, bytes: p.bytes, offset: off, crc: crc32(p.bytes) };
  });

  const out = new Uint8Array(cursor);
  const dv = new DataView(out.buffer);
  out.set(enc.encode("LNYB0001"), 0);
  out.set(enc.encode(regionId).subarray(0, 15), 8);

  dv.setUint32(24, download0Gz ? 1 : 0, true);
  dv.setUint32(28, download0Off, true);
  dv.setUint32(32, download0Len, true);
  dv.setUint32(36, download0Gz ? crc32(download0Gz) : 0, true);
  dv.setUint32(40, autoloadOff, true);
  dv.setUint32(44, autoloadBytes.length, true);
  dv.setUint32(48, crc32(autoloadBytes), true);
  dv.setUint32(52, payloads.length, true);

  for (let i = 0; i < entryMeta.length; i++) {
    const e = entryMeta[i];
    const base = HEADER_SIZE + i * ENTRY_SIZE;
    out.set(enc.encode(e.filename).subarray(0, 63), base);
    dv.setUint32(base + 64, e.offset, true);
    dv.setUint32(base + 68, e.bytes.length, true);
    dv.setUint32(base + 72, e.crc, true);
    dv.setUint32(base + 76, 0, true);
    out.set(e.bytes, e.offset);
  }

  out.set(autoloadBytes, autoloadOff);
  if (download0Gz) out.set(download0Gz, download0Off);
  return out;
}

// ---- Append PT_LOAD segment + patch LNYBANC1 anchor in stub ELF64 ----
export function packInstallerElf(stubBytes, bundleBytes) {
  const PAGE = 0x4000;
  const sdv = new DataView(stubBytes.buffer, stubBytes.byteOffset, stubBytes.byteLength);
  if (stubBytes[0] !== 0x7F || stubBytes[1] !== 0x45 || stubBytes[2] !== 0x4C || stubBytes[3] !== 0x46) {
    throw new Error("Invalid stub ELF magic");
  }
  const e_phoff = Number(sdv.getBigUint64(32, true));
  const e_phentsize = sdv.getUint16(54, true);
  const e_phnum = sdv.getUint16(56, true);

  let maxVaddrEnd = 0;
  let minFirstFileOff = Infinity;
  for (let i = 0; i < e_phnum; i++) {
    const off = e_phoff + i * e_phentsize;
    const p_type = sdv.getUint32(off, true);
    const p_offset = Number(sdv.getBigUint64(off + 8, true));
    const p_vaddr = Number(sdv.getBigUint64(off + 16, true));
    const p_memsz = Number(sdv.getBigUint64(off + 40, true));
    if (p_type === 1) { // PT_LOAD
      if (p_vaddr + p_memsz > maxVaddrEnd) maxVaddrEnd = p_vaddr + p_memsz;
      if (p_offset > 0 && p_offset < minFirstFileOff) minFirstFileOff = p_offset;
    }
  }

  const newPhEnd = e_phoff + (e_phnum + 1) * e_phentsize;
  if (newPhEnd > minFirstFileOff) {
    throw new Error("No header padding room for appended PT_LOAD");
  }

  // Locate LNYBANC1 anchor inside stub
  const anchorMagic = enc.encode("LNYBANC1");
  let anchorOff = -1;
  outer: for (let i = 0; i <= stubBytes.length - 24; i++) {
    for (let j = 0; j < 8; j++) {
      if (stubBytes[i + j] !== anchorMagic[j]) continue outer;
    }
    anchorOff = i;
    break;
  }
  if (anchorOff < 0) throw new Error("LNYBANC1 anchor not found in stub ELF");

  const bundleFileOff = alignUp(stubBytes.length, PAGE);
  const bundleVaddr = alignUp(maxVaddrEnd, PAGE);
  const totalLen = bundleFileOff + bundleBytes.length;

  const out = new Uint8Array(totalLen);
  out.set(stubBytes, 0);
  out.set(bundleBytes, bundleFileOff);

  const dv = new DataView(out.buffer);
  // Increment e_phnum
  dv.setUint16(56, e_phnum + 1, true);

  // Write new PT_LOAD program header (Elf64_Phdr = 56 bytes)
  const ph = e_phoff + e_phnum * e_phentsize;
  dv.setUint32(ph + 0, 1, true);                      // p_type = PT_LOAD
  dv.setUint32(ph + 4, 4, true);                      // p_flags = PF_R
  dv.setBigUint64(ph + 8, BigInt(bundleFileOff), true); // p_offset
  dv.setBigUint64(ph + 16, BigInt(bundleVaddr), true);  // p_vaddr
  dv.setBigUint64(ph + 24, BigInt(bundleVaddr), true);  // p_paddr
  dv.setBigUint64(ph + 32, BigInt(bundleBytes.length), true); // p_filesz
  dv.setBigUint64(ph + 40, BigInt(bundleBytes.length), true); // p_memsz
  dv.setBigUint64(ph + 48, BigInt(PAGE), true);         // p_align

  // Patch LNYBANC1 anchor (bundle_vaddr, bundle_size)
  dv.setBigUint64(anchorOff + 8, BigInt(bundleVaddr), true);
  dv.setBigUint64(anchorOff + 16, BigInt(bundleBytes.length), true);

  return out;
}

// ---- Zero-dependency ZIP builder (STORE + raw-DEFLATE pass-through) ----
export function buildZip(entries) {
  // Each entry: { name: string, data: Uint8Array, method?: 0|8, crc?: number, uncompressedSize?: number }
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const e of entries) {
    const nameBytes = enc.encode(e.name);
    const method = e.method ?? 0;
    const compSize = e.data.length;
    const uncompSize = e.uncompressedSize ?? compSize;
    const crc = e.crc ?? crc32(e.data);

    const lh = new Uint8Array(30 + nameBytes.length);
    const ldv = new DataView(lh.buffer);
    ldv.setUint32(0, 0x04034b50, true);
    ldv.setUint16(4, 20, true);
    ldv.setUint16(8, method, true);
    ldv.setUint32(14, crc, true);
    ldv.setUint32(18, compSize, true);
    ldv.setUint32(22, uncompSize, true);
    ldv.setUint16(26, nameBytes.length, true);
    lh.set(nameBytes, 30);

    const ch = new Uint8Array(46 + nameBytes.length);
    const cdv = new DataView(ch.buffer);
    cdv.setUint32(0, 0x02014b50, true);
    cdv.setUint16(4, 20, true);
    cdv.setUint16(6, 20, true);
    cdv.setUint16(10, method, true);
    cdv.setUint32(16, crc, true);
    cdv.setUint32(20, compSize, true);
    cdv.setUint32(24, uncompSize, true);
    cdv.setUint16(28, nameBytes.length, true);
    cdv.setUint32(42, offset, true);
    ch.set(nameBytes, 46);

    localParts.push(lh, e.data);
    centralParts.push(ch);
    offset += lh.length + e.data.length;
  }

  const centralSize = centralParts.reduce((s, p) => s + p.length, 0);
  const eocd = new Uint8Array(22);
  const edv = new DataView(eocd.buffer);
  edv.setUint32(0, 0x06054b50, true);
  edv.setUint16(8, entries.length, true);
  edv.setUint16(10, entries.length, true);
  edv.setUint32(12, centralSize, true);
  edv.setUint32(16, offset, true);

  return new Blob([...localParts, ...centralParts, eocd], { type: "application/zip" });
}

// ---- Browser UI Controller ----
if (typeof document !== "undefined") {
  const $ = (id) => document.getElementById(id);
  let catalog = null;
  let selected = []; // [{ id, name, filename, url?, bytes?, delayMs, custom? }]
  let busy = false;

  function setStatus(msg, cls = "") {
    const el = $("buildStatus");
    el.textContent = msg;
    el.className = "status" + (cls ? " " + cls : "");
  }

  function currentRegion() {
    const id = $("regionSelect").value || "AUTO";
    return catalog.regions.find((r) => r.id === id) || catalog.regions[0];
  }

  function generateAutoloadText() {
    const lines = [
      `# Lonely YouTube (Y2JB) Builder — ${currentRegion().label}`,
    ];
    if (selected.length === 0) {
      lines.push("# Clean Jailbreak (No HEN) — kernel exploit + elfldr :9021 only");
      return lines.join("\n") + "\n";
    }
    lines.push("!2000");
    selected.forEach((item, idx) => {
      lines.push(item.filename);
      if (idx < selected.length - 1 && item.delayMs > 0) {
        lines.push(`!${item.delayMs}`);
      }
    });
    return lines.join("\n") + "\n";
  }

  function render() {
    const region = currentRegion();
    $("targetDirLabel").textContent = `/data/${region.dir}/autoload.txt`;
    $("selectedCount").textContent = selected.length === 0
      ? "Clean JB (0 payloads)"
      : `${selected.length} payload${selected.length === 1 ? "" : "s"}`;

    // Catalog checkboxes
    const catEl = $("catalogList");
    catEl.innerHTML = "";
    for (const item of catalog.payloads) {
      const checked = selected.some((s) => s.id === item.id);
      const label = document.createElement("label");
      label.className = "p-card";
      label.innerHTML = `
        <input type="checkbox" ${checked ? "checked" : ""} ${busy ? "disabled" : ""}>
        <div class="p-meta">
          <div class="p-top">
            <span class="p-name">${item.name}</span>
            <span class="p-tag">${item.category}</span>
          </div>
          <div class="p-desc">${item.desc}</div>
        </div>
      `;
      label.querySelector("input").addEventListener("change", (ev) => {
        if (ev.target.checked) {
          const entry = {
            id: item.id,
            name: item.name,
            filename: item.filename,
            url: catalog.payloadBaseUrl + encodeURIComponent(item.filename),
            delayMs: item.delayMs || 1500,
          };
          selected = item.first ? [entry, ...selected] : [...selected, entry];
        } else {
          selected = selected.filter((s) => s.id !== item.id);
        }
        render();
      });
      catEl.appendChild(label);
    }

    // Order list
    const ordEl = $("orderList");
    ordEl.innerHTML = "";
    if (selected.length === 0) {
      const li = document.createElement("li");
      li.innerHTML = `<div class="order-info"><strong>Clean Jailbreak (No HEN)</strong><small>Kernel exploit + elfldr :9021 only</small></div>`;
      ordEl.appendChild(li);
    } else {
      selected.forEach((item, idx) => {
        const li = document.createElement("li");
        li.innerHTML = `
          <div class="order-info">
            <strong>${idx + 1}. ${item.name}</strong>
            <small>${item.filename}${item.custom ? " · Custom" : ""}</small>
          </div>
          <input type="number" class="delay-input" min="0" max="15000" step="500" value="${item.delayMs}" title="Delay (ms) after this payload">
          <div class="row-btns">
            <button type="button" data-act="up" ${idx === 0 || busy ? "disabled" : ""}>&uarr;</button>
            <button type="button" data-act="dn" ${idx === selected.length - 1 || busy ? "disabled" : ""}>&darr;</button>
            <button type="button" data-act="rm" ${busy ? "disabled" : ""}>&times;</button>
          </div>
        `;
        li.querySelector(".delay-input").addEventListener("change", (ev) => {
          item.delayMs = Math.max(0, parseInt(ev.target.value, 10) || 0);
          $("autoloadPreview").textContent = generateAutoloadText();
        });
        li.querySelector('[data-act="up"]').addEventListener("click", () => {
          [selected[idx - 1], selected[idx]] = [selected[idx], selected[idx - 1]];
          render();
        });
        li.querySelector('[data-act="dn"]').addEventListener("click", () => {
          [selected[idx + 1], selected[idx]] = [selected[idx], selected[idx + 1]];
          render();
        });
        li.querySelector('[data-act="rm"]').addEventListener("click", () => {
          selected.splice(idx, 1);
          render();
        });
        ordEl.appendChild(li);
      });
    }

    $("autoloadPreview").textContent = generateAutoloadText();
    $("buildElfBtn").disabled = busy;
    $("buildZipBtn").disabled = busy;
  }

  async function addCustomFiles(fileList) {
    for (const file of fileList) {
      if (!/\.(elf|bin)$/i.test(file.name)) continue;
      if (selected.length >= 16) { setStatus("Max 16 payloads.", "err"); break; }
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (bytes.length < 64 || bytes[0] !== 0x7F || bytes[1] !== 0x45 || bytes[2] !== 0x4C || bytes[3] !== 0x46) {
        setStatus(`Skipped ${file.name}: not a valid ELF file.`, "err");
        continue;
      }
      const cleanName = file.name.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 60);
      selected.push({ id: "custom-" + Date.now() + "-" + cleanName, name: cleanName, filename: cleanName, bytes, delayMs: 1500, custom: true });
      setStatus(`Added custom ELF: ${cleanName} (${(bytes.length / 1024).toFixed(0)} KiB)`, "ok");
    }
    render();
  }

  async function fetchBytes(url, label) {
    setStatus(`Fetching ${label}...`);
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`Failed fetching ${label} (HTTP ${resp.status})`);
    return new Uint8Array(await resp.arrayBuffer());
  }

  function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  async function resolvePayloads() {
    const resolved = [];
    for (const item of selected) {
      const bytes = item.bytes || await fetchBytes(item.url, item.filename);
      resolved.push({ filename: item.filename, bytes });
    }
    return resolved;
  }

  async function buildInstallerElf() {
    busy = true; render();
    try {
      const region = currentRegion();
      const stubBytes = await fetchBytes(catalog.autoloader.stubElf, "installer stub");
      const download0Gz = $("includeDownload0").checked
        ? await fetchBytes(catalog.autoloader.download0Gz, "download0.dat.gz")
        : null;
      const payloads = await resolvePayloads();
      const autoloadBytes = enc.encode(generateAutoloadText());

      setStatus("Packing LNYB bundle & patching ELF PT_LOAD...");
      const bundle = packLnybBundle({ regionId: region.id, download0Gz, autoloadBytes, payloads });
      const finalElf = packInstallerElf(stubBytes, bundle);
      const outName = `lonely-y2jb-${region.id.toLowerCase()}.elf`;
      triggerDownload(new Blob([finalElf], { type: "application/octet-stream" }), outName);
      setStatus(`Ready! Downloaded ${outName} (${(finalElf.length / (1024 * 1024)).toFixed(2)} MiB).`, "ok");
    } catch (err) {
      setStatus(`Build failed: ${err.message}`, "err");
    } finally {
      busy = false; render();
    }
  }

  async function buildBundleZip() {
    busy = true; render();
    try {
      const region = currentRegion();
      const entries = [];
      const autoloadBytes = enc.encode(generateAutoloadText());
      entries.push({ name: `${region.dir}/autoload.txt`, data: autoloadBytes });

      const payloads = await resolvePayloads();
      for (const p of payloads) {
        entries.push({ name: `${region.dir}/${p.filename}`, data: p.bytes });
      }

      if ($("includeDownload0").checked) {
        const gz = await fetchBytes(catalog.autoloader.download0Gz, "download0.dat.gz");
        const parsed = parseGzipStream(gz);
        const dlPath = region.id === "AUTO" ? "download0.dat" : `${region.id}/download0.dat`;
        entries.push({
          name: dlPath,
          data: parsed.deflateData,
          method: 8,
          crc: parsed.crc,
          uncompressedSize: parsed.uncompressedSize,
        });
      }

      setStatus("Building .ZIP bundle...");
      const zipBlob = buildZip(entries);
      const outName = `lonely-y2jb-${region.id.toLowerCase()}.zip`;
      triggerDownload(zipBlob, outName);
      setStatus(`Ready! Downloaded ${outName} (${(zipBlob.size / (1024 * 1024)).toFixed(2)} MiB).`, "ok");
    } catch (err) {
      setStatus(`ZIP build failed: ${err.message}`, "err");
    } finally {
      busy = false; render();
    }
  }

  async function init() {
    const resp = await fetch("./catalog.json");
    catalog = await resp.json();
    $("catalogCount").textContent = `${catalog.payloads.length} hosted`;

    const sel = $("regionSelect");
    for (const r of catalog.regions) {
      const opt = document.createElement("option");
      opt.value = r.id;
      opt.textContent = r.label;
      sel.appendChild(opt);
    }
    sel.addEventListener("change", render);

    const pBar = $("presetBar");
    for (const preset of catalog.presets) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = preset.label;
      btn.title = preset.desc;
      btn.addEventListener("click", () => {
        selected = preset.payloads
          .map((id) => catalog.payloads.find((p) => p.id === id))
          .filter(Boolean)
          .map((item) => ({
            id: item.id,
            name: item.name,
            filename: item.filename,
            url: catalog.payloadBaseUrl + encodeURIComponent(item.filename),
            delayMs: item.delayMs || 1500,
          }));
        setStatus(`Preset applied: ${preset.label}`, "ok");
        render();
      });
      pBar.appendChild(btn);
    }

    // Default to nexHEN-PS5 Suite
    selected = catalog.payloads
      .filter((p) => p.default)
      .map((item) => ({
        id: item.id,
        name: item.name,
        filename: item.filename,
        url: catalog.payloadBaseUrl + encodeURIComponent(item.filename),
        delayMs: item.delayMs || 1500,
      }));

    $("pickFilesBtn").addEventListener("click", () => $("fileInput").click());
    $("fileInput").addEventListener("change", (ev) => addCustomFiles(ev.target.files));
    const dz = $("dropZone");
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("over"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("over"));
    dz.addEventListener("drop", (e) => { e.preventDefault(); dz.classList.remove("over"); addCustomFiles(e.dataTransfer.files); });
    $("buildElfBtn").addEventListener("click", buildInstallerElf);
    $("buildZipBtn").addEventListener("click", buildBundleZip);

    // Corner Quick Guide modal + lazy YouTube Short embed
    const modal = $("guideModal");
    const tabsEl = $("guideTabs");
    const stepsPanel = $("guidePanelSteps");
    const videoPanel = $("guidePanelVideo");
    const shortFrame = $("guideShortFrame");
    const videoId = (catalog.tutorialVideoId || "").trim();

    if (videoId && tabsEl) {
      tabsEl.hidden = false;
    }

    function setGuideTab(tab) {
      const showVideo = tab === "video" && Boolean(videoId);
      stepsPanel.hidden = showVideo;
      videoPanel.hidden = !showVideo;
      tabsEl.querySelectorAll("button").forEach((b) => {
        b.classList.toggle("active", b.dataset.tab === (showVideo ? "video" : "steps"));
      });
      if (showVideo && !shortFrame.src) {
        shortFrame.src = `https://www.youtube-nocookie.com/embed/${encodeURIComponent(videoId)}?rel=0&modestbranding=1`;
      }
    }

    function closeGuide() {
      modal.classList.remove("open");
      if (shortFrame.src) shortFrame.removeAttribute("src");
      setGuideTab("steps");
    }

    $("guideFab").addEventListener("click", () => {
      setGuideTab("steps");
      modal.classList.add("open");
    });
    $("guideCloseBtn").addEventListener("click", closeGuide);
    modal.addEventListener("click", (e) => { if (e.target === modal) closeGuide(); });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && modal.classList.contains("open")) closeGuide(); });
    tabsEl.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-tab]");
      if (btn) setGuideTab(btn.dataset.tab);
    });

    render();
  }

  init().catch((err) => setStatus(`Init error: ${err.message}`, "err"));
}
