#!/usr/bin/env python3
"""
Script xác minh chữ ký RSA của chứng chỉ X.509
Thực hiện giải mã chữ ký bằng khóa công khai của CA và so sánh với hash thân chứng chỉ
"""

from pathlib import Path


def load_env_values(required_keys):
    """Đọc .env và trả về dict chứa các key bắt buộc."""
    env_path = Path(__file__).resolve().parent / ".env"
    values = {}

    try:
        with env_path.open("r", encoding="utf-8") as env_file:
            for raw_line in env_file:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Không tìm thấy file .env tại {env_path}") from exc

    missing = [key for key in required_keys if key not in values]
    if missing:
        raise ValueError(f"Thiếu các biến môi trường: {', '.join(missing)}")

    return values


env = load_env_values(["N_HEX", "E_HEX", "SIGNATURE_HEX"])

# Các thông số đã thu thập được từ chứng chỉ (load từ .env)
n = int(env["N_HEX"], 16)
e = int(env["E_HEX"], 16)
signature = int(env["SIGNATURE_HEX"], 16)

# Hash SHA-256 của phần thân chứng chỉ server
expected_hash = "d306217f7a74d994f0dd8b5ff61dd1d0e2020da2025d315e764b662d99fe9227"

print("="*70)
print("XÁC MINH CHỮ KÝ SỐ RSA CỦA CHỨNG CHỈ X.509")
print("="*70)

# BƯỚC 1: Giải mã chữ ký bằng khóa công khai
print("\n[BƯỚC 1] Giải mã chữ ký bằng khóa công khai của CA")
print(f"  Công thức: decrypted = signature^e mod n")
print(f"  Đang tính toán...")

decrypted = pow(signature, e, n)
decrypted_hex = hex(decrypted)[2:]

print(f"  ✓ Hoàn thành")
print(f"\n  Kết quả giải mã (hex): {decrypted_hex}")

# BƯỚC 2: Phân tích cấu trúc PKCS#1 v1.5
print("\n[BƯỚC 2] Phân tích cấu trúc PKCS#1 v1.5")
print(f"  Độ dài: {len(decrypted_hex)} ký tự hex = {len(decrypted_hex)//2} bytes")

# Cấu trúc PKCS#1 v1.5 padding:
# 0x00 0x01 [0xFF...] 0x00 [DigestInfo]
# DigestInfo = [Algorithm OID] + [Hash Value]

if decrypted_hex.startswith('0001'):
    print("  ✓ Bắt đầu đúng với 0x00 0x01")
    
    # Tìm vị trí của 0x00 phân cách
    separator_pos = decrypted_hex.find('00', 4)
    if separator_pos > 0:
        padding = decrypted_hex[4:separator_pos]
        print(f"  ✓ Padding FF: {len(padding)//2} bytes")
        
        # Phần DigestInfo (bao gồm OID và hash)
        digest_info = decrypted_hex[separator_pos+2:]
        print(f"  ✓ DigestInfo: {digest_info}")
        
        # OID của SHA-256: 3031300d060960864801650304020105000420
        sha256_oid = "3031300d060960864801650304020105000420"
        if digest_info.startswith(sha256_oid):
            print(f"  ✓ Thuật toán: SHA-256 (OID khớp)")
            
            # Trích xuất hash từ chữ ký
            extracted_hash = digest_info[len(sha256_oid):]
            print(f"\n  Hash trích xuất từ chữ ký:\n    {extracted_hash}")
        else:
            print(f"  ⚠ OID không khớp SHA-256")
            extracted_hash = digest_info[-64:]  # Lấy 32 bytes cuối
            print(f"\n  Hash trích xuất (32 bytes cuối):\n    {extracted_hash}")
    else:
        print("  ⚠ Không tìm thấy separator 0x00")
        extracted_hash = decrypted_hex[-64:]
        print(f"\n  Hash trích xuất (32 bytes cuối):\n    {extracted_hash}")
else:
    print("  ⚠ Không bắt đầu với 0x00 0x01")
    extracted_hash = decrypted_hex[-64:]
    print(f"\n  Hash trích xuất (32 bytes cuối):\n    {extracted_hash}")

# BƯỚC 3: So sánh hash
print("\n[BƯỚC 3] So sánh hash")
print(f"  Hash từ chữ ký: {extracted_hash}")
print(f"  Hash thân cert:  {expected_hash}")

if extracted_hash.lower() == expected_hash.lower():
    print("\n" + "="*70)
    print("✓✓✓ KẾT QUẢ: CHỨNG CHỈ HỢP LỆ ✓✓✓")
    print("="*70)
    print("\nGiải thích:")
    print("  • Chữ ký được giải mã thành công bằng khóa công khai của CA")
    print("  • Hash trích xuất từ chữ ký khớp với hash của thân chứng chỉ")
    print("  • Chứng minh rằng chứng chỉ này thực sự được CA ký")
    print("  • Nội dung chứng chỉ không bị thay đổi sau khi ký")
else:
    print("\n" + "="*70)
    print("✗✗✗ KẾT QUẢ: CHỨNG CHỈ KHÔNG HỢP LỆ ✗✗✗")
    print("="*70)
    print("\nNguyên nhân có thể:")
    print("  • Chữ ký không khớp với nội dung chứng chỉ")
    print("  • Chứng chỉ đã bị sửa đổi sau khi ký")
    print("  • Sử dụng sai khóa công khai của CA")

print("\n" + "="*70)
print("HOÀN TẤT QUÁ TRÌNH XÁC MINH")
print("="*70)
