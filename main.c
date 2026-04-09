#include <stdio.h> // Thư viện để in (printf) và nhập (scanf).
#include <stdlib.h> // Thư viện quản lý bộ nhớ.
#include <string.h> // Thư viện xử lý chuỗi.
#include "event_queue.h" // Nạp các quy tắc về hàng đợi sự kiện.
#include "log_manager.h" // Nạp các quy tắc về lưu/đọc file.

void print_menu() {
    printf("\n=========================================\n");
    printf("      SECURITY EVENT MANAGER (SIEM)      \n");
    printf("=========================================\n");
    printf("1. Show Dashboard (Active Threats)\n");
    printf("2. Add Manual Alert\n");
    printf("3. Process Highest Priority Threat\n");
    printf("4. Remove False Positive (by ID)\n");
    printf("5. Save Report (CSV) & Exit\n");
    printf("Your choice: ");
}

void clear_input_buffer() {
    int c;
    while ((c = getchar()) != '\n' && c != EOF);
}

int main() {
    SecurityEvent* queue_head = NULL; // Khởi tạo con trỏ đầu hàng đợi là rỗng.
    SecurityEvent* queue_tail = NULL; // Khởi tạo con trỏ cuối hàng đợi là rỗng.

    printf("\n[SYSTEM BOOT] Starting...\n");
    // Nạp dữ liệu cũ từ file CSV vào RAM ngay khi mở máy.
    load_raw_logs(&queue_head, &queue_tail, "incident_report.csv");

    int choice;
    do {
        print_menu();// In bảng lựa chọn 1-5 ra màn hình.
        if (scanf("%d", &choice) != 1) {// Kiểm tra nếu người dùng không nhập số.
            printf("[ERROR] Please enter a valid number!\n");
            clear_input_buffer(); // Dọn dẹp để không bị lặp vô hạn.
            choice = 0;
            continue;
        }
        clear_input_buffer();// Dọn dẹp sau khi nhập lựa chọn thành công.

        switch (choice) {
            case 1:
                display_active_threats(queue_head); // Gọi hàm duyệt danh sách và in ra bảng.
                break;
            case 2: {
                int id, severity;
                char type[100];

                // 1. Nhập ID
                printf("Enter Event ID (Integer > 0): ");
                if (scanf("%d", &id) != 1) {
                    printf("[ERROR] Invalid ID.\n");
                    clear_input_buffer();
                    break;
                }
                clear_input_buffer(); // Dọn dẹp sau khi nhập số

                // 2. Nhập Threat Type (Đưa lên trước Severity cho an toàn)
                printf("Enter Threat Type (e.g., Malware_AI): ");
                scanf("%99s", type);
                clear_input_buffer(); // Dọn dẹp ngay sau khi nhập chuỗi

                // 3. Nhập Severity (Dùng vòng lặp bẫy lỗi)
                while (1) {
                    printf("Enter Severity (1-Low, 2-Med, 3-High): ");
                    if (scanf("%d", &severity) != 1) {
                        printf("[ERROR] Invalid input. Please enter a number (1, 2, or 3).\n");
                        clear_input_buffer();
                        continue;
                    }
                    clear_input_buffer();

                    if (severity >= 1 && severity <= 3) {
                        break; // Hợp lệ thì thoát
                    } else {
                        printf("[ERROR] Severity must be between 1 and 3!\n");
                    }
                }

                // 4. Gọi hàm chèn
                if (priority_enqueue_event(&queue_head, &queue_tail, id, type, severity) == SUCCESS) {
                    printf(">> Alert successfully added!\n");
                }
                break;
            }
            case 3:
                process_next_event(&queue_head, &queue_tail); //Lấy phần tử đầu tiên (ưu tiên cao nhất) ra, in thông tin xử lý và xóa khỏi RAM.
                break;
            case 4: {
                int id;
                printf("Enter False Positive Event ID to remove: ");
                if (scanf("%d", &id) != 1) {
                    printf("[ERROR] Invalid ID.\n");
                    clear_input_buffer();
                    break;
                }
                remove_false_positive(&queue_head, &queue_tail, id);
                break;
            }
            case 5:
                printf("\n[SHUTDOWN] Closing system...\n");
                save_incident_report(queue_head, "incident_report.csv");// 1. Ghi toàn bộ danh sách đang có trên RAM vào file CSV để lưu trữ.
                clear_all_events(&queue_head, &queue_tail);// 2. Giải phóng sạch sẽ RAM để trả lại cho máy tính (Chống rò rỉ bộ nhớ).
                printf(">> Memory cleared.\n");
                printf("System safely shut down. Goodbye!\n");
                break;
            default:
                if(choice != 0) {
                    printf("Invalid choice. Please select 1-5.\n");
                }
        }
    } while (choice != 5);

    return 0;
}
