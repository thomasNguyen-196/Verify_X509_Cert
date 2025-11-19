## Giới thiệu

Script `main.py` mô phỏng quy trình xác minh chữ ký RSA của chứng chỉ X.509: giải mã chữ ký bằng khóa công khai CA, phân tích cấu trúc PKCS#1 v1.5 và so khớp hash SHA-256 của phần thân chứng chỉ.

## Yêu cầu

- Python 3.8+ (đã có sẵn trên macOS gần đây).
- File `.env` cùng thư mục với `main.py` chứa các tham số hex cần thiết.

## Cấu hình `.env`

Ví dụ nội dung:

```ini
N_HEX=A5F960E30487FE32779375FE28F5C6E8AF74B81C95137471313018F98D8FA218294D8215B9D4DC328DB560D47F4B640445E373F2B3E5CBA48BB429A34F0CBDB9C0B4E3200D1E39022AABB1EFBED69DE03F6BC6658128764DA060C289C2F92CCB333273705AE46E48986B7156690AE95CF47319C64A0B9D8A643D1B68AE9F996964B34E280A82793697A2E8D492CE3FC35CADA0463F802A06F7B3C3C8F6AA4DBA7EDD539ED3F6E3D0AE314F3CB66248DBF73F9ED816F70617C59CF87329445CA2DAE2281730B1B8DF853915DB86D2842E3A84851C3175A6F825F3F3B3779FD13176A2D8617EAAF40AA3C8149F993AFDAC35A4021A2ED5BCC245989C819E66FE05
E_HEX=10001
SIGNATURE_HEX=518a90de18d2a5116273e2b1d535e07655bc19051887244f2cf78cfc4fd6f0201b3718ce6e0fdfb2badebd8eb8b726918e4332b72645f9785a06d55bdddf21818562423f88a90946950a75a19257ebd08a500f368afb1f35b23c701be70a2f6a12fc79724d699f3ada0ef2350b7c8811179be09e9fc372ea052feefb735030445e140ddbd30c26c3492b697eb8ae5a39d34105599a07c91d7a9dd657a8672f55d6e95d9ddcc492784c696d4ef7dc240c9f71d9e3586a55a16e244ae1dc4bd40095ab1d9240dae85dbabb1f277efdad297d5f6d407fe6b9f95bc73f6c4abe6f7b6e5863d03e08734e90bb4c5e6316139056e71a40fa23e1102f34c74b5c2c7cac
```

Giữ giá trị ở dạng hex không khoảng trắng; bạn có thể thay bằng dữ liệu lấy từ chứng chỉ riêng.

## Hướng dẫn chạy

```bash
python3 main.py
```

Chương trình sẽ hiển thị từng bước: giải mã chữ ký, phân tích padding PKCS#1 v1.5, trích xuất hash và so sánh với hash mong đợi để kết luận chứng chỉ hợp lệ hay không.

## Ghi chú

- `expected_hash` hiện đặt cứng trong `main.py`; chỉnh trực tiếp nếu muốn kiểm tra chứng chỉ khác.
- Nếu gặp lỗi thiếu biến môi trường, kiểm tra lại tên khóa trong `.env` và đảm bảo không có ký tự thừa.
