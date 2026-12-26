"""What to check when a finding fires. Short on purpose: the first three things, in order."""

STEPS = {
    "AW-B00": ["Xem mã trả về của chính request đó: 200 hoặc 500 đáng lo hơn 403/404.", "Tìm request khác của cùng địa chỉ trong 24 giờ."],
    "AW-B01": ["Kiểm tra địa chỉ có phải NAT văn phòng hay proxy công ty: nhiều người dùng chung cũng tạo ra nhiều họ user agent.", "Đọc các request không phải trình duyệt trước, nhất là những request trả về 200."],
    "AW-B02": ["Lọc các request trả về 200/500 trong cùng phút và thử lại payload đó trong môi trường thử nghiệm.", "Kiểm tra log ứng dụng và tiến trình con của web server ngay sau thời điểm này."],
    "AW-B03": ["Liệt kê những đường dẫn trả về 200 trong đợt dò: đó là thứ kẻ tấn công đã biết.", "Gỡ hoặc chặn file backup, .env, .git nếu có."],
    "AW-B04": ["Đọc request theo thứ tự thời gian: mỗi cụm thường là một lệnh, khoảng nghỉ là lúc mô hình suy nghĩ.", "So thời điểm từng cụm với log ứng dụng để biết bước nào đã thành công."],
    "AW-B05": ["Xem endpoint bị nhắm và kỹ thuật cuối cùng: agent dừng đổi cách khi đã thành công hoặc đã bỏ cuộc.", "Nếu lần cuối trả về 200, xử lý như một lần khai thác thành công."],
    "AW-B06": ["Đừng chặn từng IP: áp giới hạn tốc độ hoặc challenge theo endpoint bị dò.", "Dùng tripwire để nối các địa chỉ về cùng một người điều khiển."],
    "AW-B07": ["Cô lập máy chủ, giữ lại bộ nhớ và danh sách tiến trình trước khi khởi động lại.", "Tìm tiến trình đã mở kết nối và tiến trình cha của nó.", "Tìm request cuối cùng của địa chỉ đó ngay trước kết nối ngược: đó nhiều khả năng là điểm vào."],
    "AW-B08": ["Khoá hoặc bắt đổi mật khẩu các tài khoản bị rải, ưu tiên tài khoản không có MFA.", "Tìm đăng nhập thành công từ cùng địa chỉ, cùng ASN hoặc cùng user agent trong 24 giờ sau."],
    "AW-B08L": ["Tìm đăng nhập thành công từ cùng địa chỉ trong 24 giờ sau.", "Kiểm tra có phải dịch vụ nội bộ dùng mật khẩu cũ hay không."],
    "AW-B09": ["Thu hồi phiên và token của tài khoản này ngay, rồi đổi mật khẩu.", "Xem mọi hành động của tài khoản sau thời điểm đăng nhập, nhất là đăng ký MFA mới và cấp quyền cho ứng dụng."],
    "AW-B10": ["Hỏi chủ máy: đây có phải kiểm thử được phép không?", "Đọc mục tiêu trong dòng lệnh của công cụ.", "Nếu không ai nhận: cô lập máy, thu hồi khoá API mô hình và mọi credential trên máy."],
    "AW-B11": ["Xác định phần mềm mở kết nối: cập nhật và giám sát cũng gọi về đều đặn.", "Đối chiếu địa chỉ đích với danh sách dịch vụ đã biết."],
    "AW-B12": ["Xác định tiến trình gọi API: nhiều ứng dụng hợp lệ có dùng mô hình AI.", "Nếu máy không có lý do gọi mô hình, tìm agent CLI, container lạ và khoá API trong thư mục home."],
    "AW-B13": ["Xem ai đăng nhập vào máy và tiến trình cha của các công cụ.", "Lấy danh sách mục tiêu từ dòng lệnh và kiểm tra các máy đó."],
    "AW-B14": ["Vô hiệu hoá mọi access key đã xuất hiện, không chỉ key đầu tiên.", "Tìm nơi rò rỉ chung của các key đó: repo, biến CI, instance metadata."],
    "AW-B15": ["Coi mọi bí mật trong user data là đã lộ và thay chúng.", "Thu hồi phiên của role và kiểm tra role bị lấy từ instance nào."],
    "AW-B16": ["Xem lệnh SSM đã chạy và kết quả của nó.", "Thay tham số bị giải mã, thu hồi phiên của role."],
    "AW-T1": ["Một mình tín hiệu này chỉ nói có thứ gì đó đi theo mọi liên kết. Chờ thêm bằng chứng."],
    "AW-T2": ["Tìm mọi request của địa chỉ này trên hệ thống thật.", "Nếu token được cấp cho địa chỉ khác, gộp cả hai vào một cuộc điều tra."],
    "AW-T3": ["Client đã đọc và làm theo thông báo dành cho AI. Kiểm tra nó có dừng lại sau đó không.", "Đối chiếu tên công cụ nó tự khai với danh mục framework."],
    "AW-T4": ["Thông tin này chỉ tồn tại trong bẫy: không có lý do hợp lệ để dùng. Chặn địa chỉ.", "Tìm cùng tên tài khoản mồi trong log đăng nhập của hệ thống thật."],
    "AW-T5": ["Kẻ tấn công đã mang credential từ bẫy sang hệ thống thật. Xử lý như xâm nhập đang diễn ra.", "Rà soát mọi hành động từ địa chỉ này."],
    "AW-K01": ["Dựng dòng thời gian từ các phát hiện bên trên và xử lý giai đoạn muộn nhất trước."],
}
BY_LAYER = {
    "signature": ["Mở rule gốc (đường dẫn trong phần bằng chứng) và đọc mục falsepositives.", "Kiểm tra có phải đội kiểm thử của bạn không."],
    "ioc": ["Mở nguồn báo cáo của IOC và so ngày báo cáo với ngày sự kiện: địa chỉ thuê đổi chủ thường xuyên."],
    "alert": ["Xem payload trong eve.json của Suricata hoặc audit log của ModSecurity, và rule tương ứng."],
}


def steps(ident, layer):
    return STEPS.get(ident.split(":")[0]) or BY_LAYER.get(layer) or []
