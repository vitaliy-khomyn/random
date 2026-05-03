import os
import mmap
import struct

SIGS = {
    '7z': {'h': b'\x37\x7A\xBC\xAF\x27\x1C', 'f': None, 'max': 200000000},
    'bz2': {'h': b'\x42\x5A\x68', 'f': None, 'max': 100000000},
    'gz': {'h': b'\x1F\x8B\x08', 'f': None, 'max': 100000000},
    'wim': {'h': b'\x4D\x53\x57\x49\x4D\x00\x00\x00', 'f': None, 'max': 1000000000},
    'mp3': {'h': b'\x49\x44\x33', 'f': None, 'max': 30000000},
    'au': {'h': b'\x2E\x73\x6E\x64', 'f': None, 'max': 20000000},
    'tif_ii': {'h': b'\x49\x49\x2A\x00', 'f': None, 'max': 100000000},
    'tif_mm': {'h': b'\x4D\x4D\x00\x2A', 'f': None, 'max': 100000000},
    'pcx': {'h': b'\x0A\x05\x01\x08', 'f': None, 'max': 10000000},
    'flv': {'h': b'\x46\x4C\x56\x01', 'f': None, 'max': 500000000},
}

def get_next_reliable_header(mm, current_idx, search_limit, ignore_magic=None):
    # A hard boundary enforcer to prevent files without footers from swallowing other files
    reliable_headers = [
        (b'\xFF\xD8\xFF', 0), (b'\x25\x50\x44\x46', 0), (b'\x50\x4B\x03\x04', 0),
        (b'\x89\x50\x4E\x47\x0D\x0A\x1A\x0A', 0), (b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1', 0),
        (b'RIFF', 0), (b'\x37\x7A\xBC\xAF\x27\x1C', 0),
        (b'\x4D\x53\x57\x49\x4D\x00\x00\x00', 0), (b'ftyp', -4), (b'ustar', -257),
        (b'\x47\x49\x46\x38', 0)
    ]
    best_idx = search_limit
    for magic, offset in reliable_headers:
        if magic == ignore_magic:
            continue
        temp_idx = current_idx
        while True:
            h_idx = mm.find(magic, temp_idx, best_idx)
            if h_idx == -1: break
            
            actual_start = max(0, h_idx + offset)
            if actual_start % 512 == 0 and current_idx <= actual_start < best_idx:
                best_idx = actual_start
                break
            temp_idx = h_idx + 1
    return best_idx

def get_valid_runs(mm, start_idx, end_idx):
    runs = []
    run_start = None
    for i in range(start_idx, end_idx, 512):
        chunk_size = min(512, end_idx - i)
        chunk = mm[i:i+chunk_size]
        if chunk == b'\x00' * chunk_size:
            if run_start is not None:
                runs.append((run_start, i))
                run_start = None
        else:
            if run_start is None:
                run_start = i
    if run_start is not None:
        runs.append((run_start, end_idx))
    return runs if runs else [(start_idx, end_idx)]

def save_file(mm, runs, fname, out_dir):
    valid_runs = []
    for r_start, r_end in runs:
        valid_runs.extend(get_valid_runs(mm, r_start, r_end))
        
    total_size = sum(r[1] - r[0] for r in valid_runs)
    if total_size == 0: return None
    
    out_path = os.path.join(out_dir, fname)
    with open(out_path, 'wb') as out_f:
        for r_start, r_end in valid_runs:
            out_f.write(mm[r_start:r_end])
            
    sectors = []
    for r_start, r_end in valid_runs:
        start_sector = r_start // 512
        end_sector = (r_end - 1) // 512 if r_end > r_start else r_start // 512
        sectors.append(str(start_sector) if start_sector == end_sector else f"{start_sector}-{end_sector}")
    return f"{fname} | Sektory: {', '.join(sectors)}"

def carve_standard_signatures(mm, file_size, out_dir, counters):
    results = []
    for ext, info in SIGS.items():
        idx = 0
        while True:
            idx = mm.find(info['h'], idx)
            if idx == -1:
                break
            
            if idx % 512 != 0:
                idx += len(info['h'])
                continue
            
            search_limit = min(idx + info['max'], file_size)
            next_file_start = get_next_reliable_header(mm, idx + len(info['h']), search_limit)
            end_idx = -1
            
            if info['f']:
                f_idx = mm.find(info['f'], idx + len(info['h']), next_file_start)
                if f_idx != -1:
                    end_idx = f_idx + len(info['f'])
            
            if end_idx == -1:
                end_idx = next_file_start
            
            if end_idx > idx:
                counters[ext] += 1
                file_ext = ext.split('_')[0]
                fname = f"carved_{counters[ext]}_{ext}.{file_ext}"
                res = save_file(mm, [(idx, end_idx)], fname, out_dir)
                if res: results.append(res)
            
            idx = end_idx if end_idx > idx else idx + len(info['h'])
    return results

def carve_jpg(mm, file_size, out_dir, counters):
    results = []
    idx = 0
    while True:
        idx = mm.find(b'\xFF\xD8\xFF', idx)
        if idx == -1: break
        
        if idx % 512 != 0:
            idx += 3
            continue
        
        limit = min(idx + 25000000, file_size)
        next_file_start = get_next_reliable_header(mm, idx + 3, limit, ignore_magic=b'\xFF\xD8\xFF')
        
        # Smart JPG carving: find the LAST footer before the next real file (skips thumbnails)
        f_idx = idx
        last_f_idx = -1
        while True:
            f_idx = mm.find(b'\xFF\xD9', f_idx + 1, next_file_start)
            if f_idx == -1: break
            last_f_idx = f_idx
            
        if last_f_idx != -1:
            end_idx = last_f_idx + 2
        else:
            end_idx = next_file_start
            
        if end_idx > idx:
            counters['jpg'] += 1
            fname = f"carved_{counters['jpg']}_jpg.jpg"
            res = save_file(mm, [(idx, end_idx)], fname, out_dir)
            if res: results.append(res)
        
        idx = end_idx if end_idx > idx else idx + 3
    return results

def carve_pdf(mm, file_size, out_dir, counters):
    results = []
    idx = 0
    while True:
        idx = mm.find(b'\x25\x50\x44\x46', idx)
        if idx == -1: break
        
        if idx % 512 != 0:
            idx += 4
            continue
        
        limit = min(idx + 100000000, file_size)
        next_file_start = get_next_reliable_header(mm, idx + 4, limit, ignore_magic=b'\x25\x50\x44\x46')
        
        f_idx = idx
        last_f_idx = -1
        while True:
            f_idx = mm.find(b'%%EOF', f_idx + 1, next_file_start)
            if f_idx == -1: break
            last_f_idx = f_idx
            
        if last_f_idx != -1:
            end_idx = min(last_f_idx + 7, file_size)
        else:
            end_idx = next_file_start
            
        if end_idx > idx:
            counters['pdf'] += 1
            fname = f"carved_{counters['pdf']}_pdf.pdf"
            res = save_file(mm, [(idx, end_idx)], fname, out_dir)
            if res: results.append(res)
        
        idx = end_idx if end_idx > idx else idx + 4
    return results

def carve_zip(mm, file_size, out_dir, counters):
    results = []
    idx = 0
    while True:
        idx = mm.find(b'\x50\x4B\x03\x04', idx)
        if idx == -1: break
        
        if idx % 512 != 0:
            idx += 4
            continue
        
        limit = min(idx + 500000000, file_size)
        next_file_start = get_next_reliable_header(mm, idx + 4, limit, ignore_magic=b'\x50\x4B\x03\x04')
        
        # Smart ZIP carving: Find the LAST EOCD before the next file (handles nested zips)
        eocd_idx = idx + 4
        last_eocd_idx = -1
        while True:
            eocd_idx = mm.find(b'\x50\x4B\x05\x06', eocd_idx + 1, next_file_start)
            if eocd_idx == -1: break
            last_eocd_idx = eocd_idx
            
        if last_eocd_idx != -1 and last_eocd_idx + 22 <= file_size:
            comment_len = struct.unpack('<H', mm[last_eocd_idx+20:last_eocd_idx+22])[0]
            end_idx = min(last_eocd_idx + 22 + comment_len, file_size)
        else:
            end_idx = next_file_start
            
        if end_idx > idx:
            chain_data = mm[idx:min(idx + 10000, end_idx)]
            ext = 'zip'
            # Check uncompressed local file headers to identify OOXML files
            if b'word/document.xml' in chain_data:
                ext = 'docx'
            elif b'xl/workbook.xml' in chain_data:
                ext = 'xlsx'
            elif b'ppt/presentation.xml' in chain_data:
                ext = 'pptx'
                
            counters[ext] += 1
            fname = f"carved_{counters[ext]}_{ext}.{ext}"
            res = save_file(mm, [(idx, end_idx)], fname, out_dir)
            if res: results.append(res)
            
        idx = end_idx if end_idx > idx else idx + 4
    return results

def carve_mpg(mm, file_size, out_dir, counters):
    results = []
    idx = 0
    while True:
        idx = mm.find(b'\x00\x00\x01\xBA', idx)
        if idx == -1: break
        
        if idx % 512 != 0:
            idx += 4
            continue
        
        limit = min(idx + 500000000, file_size)
        next_file_start = get_next_reliable_header(mm, idx + 4, limit)
        
        # Smart MPG carving: Skip repeated packet headers down to the Sequence End Marker
        f_idx = mm.find(b'\x00\x00\x01\xB9', idx, next_file_start)
        if f_idx != -1:
            end_idx = f_idx + 4
        else:
            end_idx = next_file_start
            
        if end_idx > idx:
            counters['mpg'] += 1
            fname = f"carved_{counters['mpg']}_mpg.mpg"
            res = save_file(mm, [(idx, end_idx)], fname, out_dir)
            if res: results.append(res)
            
        idx = end_idx if end_idx > idx else idx + 4
    return results

def carve_riff(mm, file_size, out_dir, counters):
    results = []
    idx = 0
    while True:
        idx = mm.find(b'RIFF', idx)
        if idx == -1:
            break
        
        if idx % 512 != 0:
            idx += 4
            continue
        
        if idx + 8 <= file_size:
            riff_size = struct.unpack('<I', mm[idx+4:idx+8])[0]
            
            bytes_found = 8
            current_idx = idx + 8
            while bytes_found < riff_size + 8 and current_idx < file_size:
                if mm[current_idx:current_idx+512] == b'\x00' * 512:
                    current_idx += 512
                else:
                    bytes_found += 512
                    current_idx += 512
            
            end_idx = min(current_idx, file_size)
            riff_type = mm[idx+8:idx+12]
            ext = 'avi' if riff_type == b'AVI ' else 'wav'
            
            counters[ext] += 1
            fname = f"carved_{counters[ext]}_{ext}.{ext}"
            res = save_file(mm, [(idx, end_idx)], fname, out_dir)
            if res: results.append(res)
            
            idx = end_idx
        else:
            idx += 4
    return results

def carve_isobmff(mm, file_size, out_dir, counters):
    results = []
    idx = 0
    while True:
        idx = mm.find(b'ftyp', idx)
        if idx == -1:
            break
        
        if idx >= 4 and idx + 4 <= file_size:
            start_idx = idx - 4
            if start_idx % 512 != 0:
                idx += 4
                continue
            
            current_idx = start_idx
            
            # Sequentially step through ISOBMFF boxes to get the full video
            while current_idx < file_size - 8:
                if current_idx % 512 == 0 and mm[current_idx:current_idx+512] == b'\x00' * 512:
                    current_idx += 512
                    continue
                    
                try:
                    box_size = struct.unpack('>I', mm[current_idx:current_idx+4])[0]
                    box_type = mm[current_idx+4:current_idx+8]
                    if box_size == 1:
                        if current_idx + 16 > file_size: break
                        box_size = struct.unpack('>Q', mm[current_idx+8:current_idx+16])[0]
                    elif box_size == 0:
                        break # Box extends to EOF
                    if box_size < 8:
                        break
                    current_idx += box_size
                except struct.error:
                    break
                    
            if current_idx > start_idx + 8:
                end_idx = min(current_idx, file_size)
                
                major_brand = mm[idx+4:idx+8]
                ext = 'mov' if major_brand == b'qt  ' else 'mp4'
                counters[ext] += 1
                fname = f"carved_{counters[ext]}_vid.{ext}"
                res = save_file(mm, [(start_idx, end_idx)], fname, out_dir)
                if res: results.append(res)
                
                idx = end_idx
            else:
                idx += 4
        else:
            idx += 4
    return results

def carve_bmp(mm, file_size, out_dir, counters):
    results = []
    idx = 0
    while True:
        idx = mm.find(b'\x42\x4D', idx)
        if idx == -1:
            break
        
        if idx % 512 != 0:
            idx += 2
            continue
        
        if idx + 6 <= file_size:
            bmp_size = struct.unpack('<I', mm[idx+2:idx+6])[0]
            if 14 < bmp_size < 100000000:
                bytes_found = 0
                current_idx = idx
                while bytes_found < bmp_size and current_idx < file_size:
                    if mm[current_idx:current_idx+512] == b'\x00' * 512:
                        current_idx += 512
                    else:
                        bytes_found += 512
                        current_idx += 512
                end_idx = min(current_idx, file_size)
                
                counters['bmp'] += 1
                fname = f"carved_{counters['bmp']}_bmp.bmp"
                res = save_file(mm, [(idx, end_idx)], fname, out_dir)
                if res: results.append(res)
                
                idx = end_idx
            else:
                idx += 2
        else:
            idx += 2
    return results

def carve_tar(mm, file_size, out_dir, counters):
    results = []
    idx = 0
    while True:
        # Search for 'ustar' without the null byte to catch both POSIX and GNU tar formats
        idx = mm.find(b'ustar', idx)
        if idx == -1:
            break

        # The header should start 257 bytes before the magic string
        start_idx = idx - 257
        if start_idx < 0 or start_idx % 512 != 0:
            idx += 5
            continue

        current_pos = start_idx
        
        # A TAR archive ends with two 512-byte null blocks.
        # We will step through the archive block by block.
        while current_pos + 1024 <= file_size:
            header = mm[current_pos : current_pos + 512]
            
            # Check for the end-of-archive marker (two consecutive null blocks)
            if header == b'\x00' * 512:
                next_block = mm[current_pos + 512 : current_pos + 1024]
                if next_block == b'\x00' * 512:
                    current_pos += 1024 # Include the null blocks in the final file size
                    break # Found end of archive
                else:
                    current_pos += 512 # Skip fragmented gap
                    continue
            
            # Basic validation: check for 'ustar' in the right place (handles both variants)
            if header[257:262] != b'ustar':
                # This isn't a valid subsequent header, so the archive must have ended here.
                break

            try:
                # File size is an octal string at offset 124 for 12 bytes
                size_field = header[124:136].split(b'\x00')[0].strip()
                file_content_size = int(size_field, 8) if size_field else 0
            except ValueError:
                # If size is not valid octal, this archive is likely corrupt.
                break

            # Advance past the header and the file content.
            # File content is padded to a 512-byte boundary.
            current_pos += 512  # Move past header
            current_pos += (file_content_size + 511) & ~511 # Move past file data (rounded up to 512)

        end_idx = min(current_pos, file_size)

        if end_idx > start_idx:
            counters['tar'] += 1
            fname = f"carved_{counters['tar']}_tar.tar"
            res = save_file(mm, [(start_idx, end_idx)], fname, out_dir)
            if res: results.append(res)
            
        idx = end_idx if end_idx > start_idx else start_idx + 512
    return results

def carve_png(mm, file_size, out_dir, counters):
    results = []
    idx = 0
    png_sig = b'\x89\x50\x4E\x47\x0D\x0A\x1A\x0A'
    while True:
        idx = mm.find(png_sig, idx)
        if idx == -1:
            break
            
        if idx % 512 != 0:
            idx += 8
            continue
            
        current_idx = idx + 8
        found_end = False
        
        # Smart PNG carving: Read chunks sequentially to avoid false footers
        while current_idx < file_size - 12:
            if current_idx % 512 == 0 and mm[current_idx:current_idx+512] == b'\x00' * 512:
                current_idx += 512
                continue
                
            try:
                chunk_len = struct.unpack('>I', mm[current_idx:current_idx+4])[0]
                chunk_type = mm[current_idx+4:current_idx+8]
            except struct.error:
                break
            if chunk_len < 100000000 and chunk_type.isalpha():
                current_idx += chunk_len + 12
                if chunk_type == b'IEND':
                    found_end = True
                    break
            else:
                break
                
        if found_end:
            end_idx = current_idx
        else:
            # Fallback for heavily damaged fragments
            limit = min(idx + 50000000, file_size)
            end_idx = get_next_reliable_header(mm, idx + 8, limit)
                
        counters['png'] += 1
        fname = f"carved_{counters['png']}_png.png"
        results.append(save_file(mm, [(idx, end_idx)], fname, out_dir))
        idx = end_idx
    return results

def carve_asf(mm, file_size, out_dir, counters):
    results = []
    idx = 0
    asf_sig = b'\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C'
    # ASF Video Stream GUID to detect WMV
    video_stream_guid = b'\xC0\xEF\x19\xBC\x4D\x5B\xCF\x11\xA8\xFD\x00\x80\x5F\x5C\x44\x2B'
    while True:
        idx = mm.find(asf_sig, idx)
        if idx == -1: break
        
        if idx % 512 != 0:
            idx += len(asf_sig)
            continue
        
        max_size = 500000000
        limit = min(idx + max_size, file_size)
        end_idx = get_next_reliable_header(mm, idx + len(asf_sig), limit)
        
        # Scan the first few KB for the Video GUID. If missing, assume audio-only (WMA).
        header_data = mm[idx:min(idx + 10000, file_size)]
        ext = 'wmv' if video_stream_guid in header_data else 'wma'
            
        counters[ext] += 1
        fname = f"carved_{counters[ext]}_{ext}.{ext}"
        res = save_file(mm, [(idx, end_idx)], fname, out_dir)
        if res: results.append(res)
        idx = end_idx
    return results

def carve_ole2(mm, file_size, out_dir, counters):
    results = []
    idx = 0
    ole_sig = b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1'
    while True:
        idx = mm.find(ole_sig, idx)
        if idx == -1: break
        
        if idx % 512 != 0:
            idx += len(ole_sig)
            continue
        
        max_size = 100000000
        limit = min(idx + max_size, file_size)
        end_idx = get_next_reliable_header(mm, idx + len(ole_sig), limit)
        
        # Scan for UTF-16LE stream names to guess the Microsoft Office application
        sample = mm[idx:min(end_idx, idx + 5000000)]
        if b'W\x00o\x00r\x00k\x00b\x00o\x00o\x00k' in sample:
            ext = 'xls'
        elif b'P\x00o\x00w\x00e\x00r\x00P\x00o\x00i\x00n\x00t\x00 \x00D\x00o\x00c\x00u\x00m\x00e\x00n\x00t' in sample:
            ext = 'ppt'
        elif b'W\x00o\x00r\x00d\x00D\x00o\x00c\x00u\x00m\x00e\x00n\x00t' in sample:
            ext = 'doc'
        else:
            ext = 'ole2' # Fallback
            
        counters[ext] += 1
        fname = f"carved_{counters[ext]}_{ext}.{ext}"
        res = save_file(mm, [(idx, end_idx)], fname, out_dir)
        if res: results.append(res)
        idx = end_idx
    return results

def carve_gif(mm, file_size, out_dir, counters):
    results = []
    idx = 0
    while True:
        idx = mm.find(b'\x47\x49\x46\x38', idx)
        if idx == -1: break
        
        if idx % 512 != 0:
            idx += 4
            continue
        
        limit = min(idx + 25000000, file_size)
        next_file_start = get_next_reliable_header(mm, idx + 4, limit, ignore_magic=b'\x47\x49\x46\x38')
        
        f_idx = idx
        last_f_idx = -1
        while True:
            f_idx = mm.find(b'\x00\x3B', f_idx + 1, next_file_start)
            if f_idx == -1: break
            last_f_idx = f_idx
            
        if last_f_idx != -1:
            end_idx = min(last_f_idx + 2, file_size)
        else:
            end_idx = next_file_start
            
        if end_idx > idx:
            counters['gif'] += 1
            fname = f"carved_{counters['gif']}_gif.gif"
            res = save_file(mm, [(idx, end_idx)], fname, out_dir)
            if res: results.append(res)
        
        idx = end_idx if end_idx > idx else idx + 4
    return results

def carve_all_formats(image_path, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    results = []
    
    counters = {k: 0 for k in SIGS}
    counters.update({
        'bmp': 0, 'avi': 0, 'wav': 0, 'tar': 0, 'png': 0, 'gif': 0,
        'mp4': 0, 'mov': 0, 
        'wma': 0, 'wmv': 0, 
        'doc': 0, 'xls': 0, 'ppt': 0, 'ole2': 0,
        'jpg': 0, 'pdf': 0, 'zip': 0, 'mpg': 0,
        'docx': 0, 'xlsx': 0, 'pptx': 0
    })

    with open(image_path, 'rb') as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        file_size = len(mm)

        # Run highly confident footers first so they claim correct clusters
        results.extend(carve_zip(mm, file_size, out_dir, counters))
        results.extend(carve_png(mm, file_size, out_dir, counters))
        results.extend(carve_pdf(mm, file_size, out_dir, counters))
        results.extend(carve_gif(mm, file_size, out_dir, counters))
        results.extend(carve_mpg(mm, file_size, out_dir, counters))
        results.extend(carve_jpg(mm, file_size, out_dir, counters))
        # Run reliable internal size calculation next
        results.extend(carve_tar(mm, file_size, out_dir, counters))
        results.extend(carve_isobmff(mm, file_size, out_dir, counters))
        results.extend(carve_riff(mm, file_size, out_dir, counters))
        results.extend(carve_bmp(mm, file_size, out_dir, counters))
        # Finally, run weak headers that use leftover space
        results.extend(carve_asf(mm, file_size, out_dir, counters))
        results.extend(carve_ole2(mm, file_size, out_dir, counters))
        results.extend(carve_standard_signatures(mm, file_size, out_dir, counters))

        mm.close()
        
    return [r for r in results if r]

if __name__ == "__main__":
    import sys
    import os

    if len(sys.argv) != 3:
        print(f"Usage: python {sys.argv[0]} <image_file> <output_folder>")
        sys.exit(1)

    image_file = sys.argv[1]
    out_folder = sys.argv[2]
    
    report = carve_all_formats(image_file, out_folder)
    
    with open("scan.txt", "a") as f:
        if report:
            f.write("\n".join(report) + "\n")
