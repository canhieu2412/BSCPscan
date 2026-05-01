# pwnBSCP - Hướng Dẫn Sử Dụng Chi Tiết

Tài liệu này tập trung vào cách dùng thực chiến cho lab PortSwigger/BSCP với `pwnBSCP`.

## 1. Mục tiêu công cụ

`pwnBSCP` đi theo flow:

1. `Recon` để thu thập bề mặt tấn công.
2. `Suggest` để sinh findings, motif queue, plans.
3. `Exploit` để chạy plan theo category hoặc plan id.

Công cụ có guardrail lab-only, chỉ nhận lab id WSA 32 ký tự hex.

## 2. Chuẩn bị môi trường

Yêu cầu:

- Python 3
- Gói trong `requirements.txt`

Cài nhanh:

```bash
cd /home/canhieu/pwnBSCP
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Chạy help:

```bash
python3 pwnbscp.py -h
```

## 3. Cách chạy dễ nhất: Menu

Mở menu:

```bash
python3 pwnbscp.py
```

hoặc:

```bash
python3 pwnbscp.py menu
python3 pwnbscp.py --menu
```

Menu sẽ hỏi tuần tự:

- Action
- Lab id
- Username/Password (`-` để bỏ qua login attempt)
- Có dùng Burp không
- Timeout
- Ẩn/hiện progress
- Đường dẫn file report JSON
- Prompt bổ sung theo action (ví dụ `--cmd`, OAST, exploit-server fields)
- Có bật active exploit không

Menu actions hiện có:

- `scan`
- `recon`
- `upload`
- `xss`
- `ssrf`
- `lfi`
- `cmdi`
- `exploit-server`
- `auto`
- `sqli`
- `graphql`
- `jwt`
- `sspp`
- `ssti`

## 4. Hai kiểu CLI còn lại

### 4.1 Shortcut action

Ví dụ:

```bash
python3 pwnbscp.py scan <labid>
python3 pwnbscp.py upload <labid> --cmd id
python3 pwnbscp.py ssrf <labid>
python3 pwnbscp.py exploit-server <labid> --exploit-body '<script>alert(1)</script>'
```

Lưu ý:

- Action có exploit runner (`upload`, `xss`, `ssrf`, `lfi`, `cmdi`, `exploit-server`, `auto`) sẽ tự bật active mode.
- Action detector-only (`sqli`, `jwt`, `graphql`, `ssti`, `sspp`, `bruteforce`, `password-reset`) sẽ về flow suggest.

### 4.2 Full mode

Ví dụ:

```bash
python3 pwnbscp.py --id <labid> --mode recon
python3 pwnbscp.py --id <labid> --mode suggest
python3 pwnbscp.py --id <labid> --mode exploit --category upload --active --cmd id
python3 pwnbscp.py --id <labid> --mode autopwn-lab --active
```

## 5. Giải thích mode

- `recon`: chỉ in findings/state/motif/payload hints, không exploit.
- `suggest`: recon + sinh plans, không chạy exploit.
- `exploit`: chạy plans theo `--category` hoặc `plan_id`.
- `autopwn-lab`: chạy tất cả plans đã sinh (bị chặn mutating nếu không active).

## 6. `--active` và Safe mode

`Safe mode` (không có `--active`):

- Vẫn scan/detect/suggest bình thường.
- Plan mutating trả `dry-run`.

`Active mode`:

- Cho phép bước thay đổi state lab.
- Dùng khi bạn thật sự muốn khai thác.

Ví dụ bắt buộc active để có tác dụng:

- `upload` (upload file thật)
- `lfi` read thử payload traversal
- `ssrf` replay stock check có payload
- `cmdi` gửi payload blind OAST
- `comment-marker`
- `exploit-server-publish`

## 7. Burp Proxy

Dùng `--burp` để route qua Burp.

Tool sẽ auto thử theo thứ tự:

- `http://127.0.0.1:8080`
- `http://localhost:8080`
- WSL gateway IP từ `/etc/resolv.conf` nếu đang chạy trong WSL

Ví dụ:

```bash
python3 pwnbscp.py upload <labid> --cmd whoami --burp
```

Muốn ép proxy cụ thể:

```bash
python3 pwnbscp.py upload <labid> --cmd whoami --proxy-url http://127.0.0.1:8080
python3 pwnbscp.py scan <labid> --proxy-url http://172.29.80.1:8080
```

Nếu lỗi `Cannot connect to proxy`:

- Mở Burp.
- Bật Proxy listener `127.0.0.1:8080` hoặc `0.0.0.0:8080`.
- Nếu đang chạy WSL và Burp nằm bên Windows, thử `--proxy-url http://<windows-host-ip>:8080`.
- Chạy lại lệnh.

## 8. Đầu ra sẽ thấy gì

Mỗi lần chạy sẽ có các khối:

- `Findings`: detector output.
- `State`: trạng thái recon quan trọng.
- `Motif Queue`: gợi ý hotspot theo motif PortSwigger (score/reason/surface/probe).
- `Plans`: plan có thể chạy.
- `Payload Hints`: payload gợi ý theo category.
- `Results`: kết quả exploit run.

## 9. Khai thác theo category và plan id

`--category` chấp nhận:

- Category (`upload`, `ssrf`, `xss`, ...)
- Hoặc plan id cụ thể (`file-upload-probe`, `ssrf-stock-probe`, ...)

Ví dụ:

```bash
python3 pwnbscp.py --id <labid> --mode exploit --category upload --active --cmd id
python3 pwnbscp.py --id <labid> --mode exploit --category file-upload-probe --active --cmd id
```

## 10. Danh sách exploit runner đang có

Exploit runner thật hiện tại:

- `auth`
- `access-control`
- `xss`
- `lfi`
- `ssrf`
- `cmdi`
- `upload`
- `exploit-server`

Detector-only (chưa có runner exploit đầy đủ):

- `brute-force`
- `password-reset`
- `sqli`
- `jwt`
- `graphql`
- `api`
- `csrf`
- `cors`
- `xxe`
- `ssti`
- `sspp`
- `prototype-pollution`
- `web-cache-poisoning`
- `host-header`
- `request-smuggling`
- `deserialization`

## 11. Các lệnh thực chiến mẫu

### 11.1 Scan toàn diện + report JSON

```bash
python3 pwnbscp.py scan <labid> --report-json out.json
```

### 11.2 Upload RCE + chạy lệnh

```bash
python3 pwnbscp.py upload <labid> -u wiener -p peter --cmd id
```

### 11.3 Blind CMDi qua Burp Collaborator

```bash
python3 pwnbscp.py cmdi <labid> --oast-domain <payload>.burpcollaborator.net
```

Nếu lab là reflected stock-check CMDi hoặc upload webshell execute được, tool sẽ tự mở prompt:

```text
cmdi:.$
webshell:.$
```

Builtins:

- `history`
- `!n`
- `pwd`
- `cd <dir>`
- `exit`

`--oast-domain` nhận cả host hoặc URL đầy đủ, ví dụ đều hợp lệ:

```bash
--oast-domain j6qndihwg8p65hsph8sfwlnyhpngb8zx.oastify.com
--oast-domain http://j6qndihwg8p65hsph8sfwlnyhpngb8zx.oastify.com/
```

### 11.4 Exploit server

Store payload:

```bash
python3 pwnbscp.py exploit-server <labid> \
  --exploit-file /exploit \
  --exploit-body '<script>alert(1)</script>'
```

Store + deliver:

```bash
python3 pwnbscp.py exploit-server <labid> \
  --exploit-file /exploit \
  --exploit-body '<script>alert(1)</script>' \
  --deliver-exploit
```

### 11.5 Dùng full mode để lọc chính xác

```bash
python3 pwnbscp.py --id <labid> --mode exploit --category ssrf --active --timeout 10
```

## 12. Đọc file report JSON

Bật bằng:

```bash
python3 pwnbscp.py scan <labid> --report-json out.json
```

JSON sẽ có:

- `findings`
- `motif_hints`
- `state`
- `plans`
- `results`

Use case:

- So sánh trước/sau khi exploit.
- Lưu bằng chứng.
- Tạo pipeline xử lý kết quả tự động.

## 13. Lỗi thường gặp

`Expected a 32-character Web Security Academy lab id`

- Lab id sai format.

`The lab appears to be finished`

- Lab đã solve hoặc instance hết hạn.

`Cannot connect to proxy` / `Burp proxy unreachable`

- Burp listener chưa chạy đúng.
- Nếu đang dùng WSL, `127.0.0.1` có thể không map sang Windows listener.
- Dùng `--proxy-url http://<windows-host-ip>:8080`.

`No exploit plans matched category or plan id`

- Gõ sai category/plan id.
- Hoặc lab hiện tại chưa tạo ra plan đó.

## 14. Workflow khuyến nghị khi làm BSCP

1. Chạy `scan` để lấy bức tranh tổng thể.
2. Đọc `Motif Queue` để ưu tiên hotspot.
3. Chạy detector focus theo nghi ngờ (`sqli`, `jwt`, `graphql`, ...).
4. Khi chắc hướng, chuyển sang exploit category tương ứng.
5. Ghi lại `--report-json` cho mỗi phase.
6. Nếu cần proxy/manual, bật `--burp` hoặc ép `--proxy-url`.

## 15. Tài liệu liên quan

- Tổng quan project: `README.md`
- Nguồn port/research: `SOURCES.md`
- Danh sách taxonomy nhanh: `python3 pwnbscp.py --list`
