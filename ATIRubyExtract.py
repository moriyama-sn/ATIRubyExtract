import os
import re
import struct

TARGET_FILES = [
    "Eyes.so2",
    "Agent.so2",
    "AgentHead.so2",
    "HairComp.so2",
]

def extract_so2(filename):
    if not os.path.exists(filename):
        print(f"Skipping {filename} (not found)")
        return

    with open(filename, "rb") as f:
        data = f.read()

    out_dir = os.path.splitext(filename)[0] + "_extracted"
    os.makedirs(out_dir, exist_ok=True)

    ssh_matches = list(re.finditer(rb"Rhino/([^\x00]+)\.ssh", data))
    file_len = len(data)

    submeshes = []
    pos = 0

    # 0x4329-0x4635: Main submesh discovery loop from atiruby.exe
    while pos < file_len - 8:
        idx = data.find(b"File", pos)
        if idx == -1 or idx >= file_len - 8:
            break

        # Match to the preceding Rhino/<name>.ssh string
        sub_name = f"submesh_{len(submeshes):02d}"
        for m in reversed(ssh_matches):
            if m.start() < idx and idx - m.start() < 2048:
                sub_name = m.group(1).decode("ascii", errors="ignore")
                break

        # 0x4380-0x43CF: Scan 0x401 (1025) bytes from idx - 1 to idx + 1023
        # for the LAST uint32 == 0x00000029 (')\0\0\0')
        hdr_off = None
        scan_end = min(idx + 1024, file_len - 4)
        for offset in range(idx - 1, scan_end):
            if struct.unpack_from("<I", data, offset)[0] == 0x29:
                hdr_off = offset + 0x0D  # 0x43B8: add eax, 0xd

        if hdr_off is None or hdr_off >= file_len - 32:
            pos = idx + 1
            continue

        # 0x43E2-0x4401: Check if uint32 at hdr_off == 0 (WeightedMorphed flag)
        first_dword = struct.unpack_from("<I", data, hdr_off)[0]
        is_morphed = (first_dword == 0)

        idx_hdr_off = 0
        uv_stride = 0

        if is_morphed:
            # 0x444A: add dword ptr [0xc9c0], 0x70
            hdr_off += 0x70

            # 0x4468-0x44B4: Read the 4 header dwords
            morph_stride = struct.unpack_from("<I", data, hdr_off)[0]        # [0xd234] (+0x00, e.g. 24)
            v_count      = struct.unpack_from("<I", data, hdr_off + 4)[0]    # [0xd238] (+0x04, e.g. 2130)
            uv_stride    = struct.unpack_from("<I", data, hdr_off + 0x18)[0] # [0xd23c] (+0x18, e.g. 52)
            uv_v_count   = struct.unpack_from("<I", data, hdr_off + 0x1C)[0] # [0xd240] (+0x1C, e.g. 2130)

            # 0x44D0-0x44F1: mul [0xd23c]*[0xd240] + mul [0xd234]*[0xd238] + 0x30
            walk = hdr_off + (uv_stride * uv_v_count) + (morph_stride * v_count) + 0x30

            # 0x44F7-0x452C: Morph target 1
            m_stride, m_cnt = struct.unpack_from("<2I", data, walk)
            walk += (m_stride * m_cnt) + 0x30

            # 0x4532-0x4567: Morph target 2
            m_stride, m_cnt = struct.unpack_from("<2I", data, walk)
            walk += (m_stride * m_cnt) + 0x30

            # 0x456D-0x4596: While next dword == m_stride, skip additional morph targets
            while walk + 8 <= file_len:
                next_dword = struct.unpack_from("<I", data, walk)[0]
                if next_dword != m_stride:
                    break
                walk += (m_stride * m_cnt) + 0x30

            # 0x4598-0x45AB: sub ebx, 4 -> stores index header offset
            idx_hdr_off = walk - 4
            # 0x462E: [0xc9c0] advances from walk + 1
            pos = walk + 1
        else:
            # 0x43E2 & 0x462E: For standard meshes, [0xc9c0] advances from hdr_off + 1
            pos = hdr_off + 1

        submeshes.append({
            "name": sub_name,
            "hdr_off": hdr_off,
            "is_morphed": is_morphed,
            "idx_hdr_off": idx_hdr_off,
            "uv_stride": uv_stride,
        })

    print(f"\n=== Processing {filename} ({len(submeshes)} submeshes) ===")

    for i, sm in enumerate(submeshes):
        sub_name = sm["name"]
        hdr_off = sm["hdr_off"]
        is_morphed = sm["is_morphed"]

        verts, uvs, norms, faces = [], [], [], []

        if not is_morphed:
            # 0x4750-0x4F02: Standard Mesh Decoder
            stride, v_count = struct.unpack_from("<2I", data, hdr_off)

            for v in range(v_count):
                v_off = hdr_off + 0x10 + v * stride
                x, y, z = struct.unpack_from("<3f", data, v_off)
                verts.append((x, y, z))

                if stride >= 0x34:
                    u, tv = struct.unpack_from("<2f", data, v_off + 0x2C)
                    uvs.append((u, 1.0 - tv))
                else:
                    uvs.append((0.0, 0.0))

                nx, ny, nz = struct.unpack_from("<3f", data, v_off + 0x20)
                norms.append((nx, ny, nz))

            # 0x4C78-0x4DA4: Index count at hdr_off + 0x14 + v_count * stride
            i_meta_off = hdr_off + 0x14 + v_count * stride
            raw_idx_val = struct.unpack_from("<I", data, i_meta_off)[0]
            tri_count = raw_idx_val // 3
            i_start = hdr_off + 0x20 + v_count * stride

            for t in range(tri_count):
                i0, i1, i2 = struct.unpack_from("<3H", data, i_start + t * 6)
                faces.append((i0 + 1, i1 + 1, i2 + 1))

            mode_str = f"Standard (stride {stride})"

        else:
            # 0x4FC0-0x56A9: WeightedMorphed Mesh Decoder
            morph_stride, v_count = struct.unpack_from("<2I", data, hdr_off)
            uv_stride = sm["uv_stride"]
            uv_base = hdr_off + 0x3C + (morph_stride * v_count)

            for v in range(v_count):
                # 0x5025-0x50B0 & 0x52EB-0x5379: Base positions (+0x00) and normals (+0x0C) at hdr_off + 0x28
                m_off = hdr_off + 0x28 + v * morph_stride
                x, y, z = struct.unpack_from("<3f", data, m_off)
                nx, ny, nz = struct.unpack_from("<3f", data, m_off + 0x0C)
                verts.append((x, y, z))
                norms.append((nx, ny, nz))

                # 0x51B1-0x5225: UVs at hdr_off + 0x3C + (morph_stride * v_count) + (v * uv_stride)
                uv_off = uv_base + v * uv_stride
                u, tv = struct.unpack_from("<2f", data, uv_off)
                uvs.append((u, 1.0 - tv))

            # 0x543D-0x5542: Index count at idx_hdr_off, triangles at idx_hdr_off + 0x0C
            idx_hdr_off = sm["idx_hdr_off"]
            raw_idx_val = struct.unpack_from("<I", data, idx_hdr_off)[0]
            tri_count = raw_idx_val // 3
            i_start = idx_hdr_off + 0x0C

            for t in range(tri_count):
                i0, i1, i2 = struct.unpack_from("<3H", data, i_start + t * 6)
                faces.append((i0 + 1, i1 + 1, i2 + 1))

            mode_str = f"WeightedMorphed (stride {morph_stride}+{uv_stride})"

        obj_path = os.path.join(out_dir, f"{i:02d}_{sub_name}.obj")
        with open(obj_path, "w") as out:
            out.write(f"# Extracted from {filename} | Submesh: {sub_name} | {mode_str}\n")
            out.write(f"o {sub_name}\n")
            for x, y, z in verts:
                out.write(f"v {x:.6f} {y:.6f} {z:.6f}\n")
            for u, tv in uvs:
                out.write(f"vt {u:.6f} {tv:.6f}\n")
            for nx, ny, nz in norms:
                out.write(f"vn {nx:.6f} {ny:.6f} {nz:.6f}\n")
            for a, b, c in faces:
                out.write(f"f {a}/{a}/{a} {b}/{b}/{b} {c}/{c}/{c}\n")

        print(f"  [{i:02d}] {sub_name}.obj -> {v_count} verts, {len(faces)} tris [{mode_str}]")

if __name__ == "__main__":
    for f in TARGET_FILES:
        extract_so2(f)
    print("\nDone!")