#include <stdio.h> // Dùng cho các hàm in ra màn hình (printf, sprintf)
#include <stdlib.h> // CHỦ CHỐT: Cung cấp hàm malloc() và free() để cấp phát bộ nhớ động.
#include <string.h> // Cung cấp strlen() và strcpy() để xử lý chuỗi ký tự.
#include <time.h>   // Dùng để lấy thời gian thực của hệ thống máy tính.
#include "event_queue.h"    // Nhúng file thiết kế cấu trúc để file này hiểu SecurityEvent là gì.

int is_empty(SecurityEvent* head) {
    return head == NULL;
}
// check if queue is empty or not
SecurityEvent* find_event_by_id(SecurityEvent* head, int id) {
    SecurityEvent* current = head;
    while (current != NULL) {
        if (current->event_id == id) {
            return current;  // Dừng hàm ngay lập tức và trả về địa chỉ của Node nếu thấy
        }
        current = current->next; // Nhảy sang Node tiếp theo
    }
    return NULL;// Trả về NULL nếu duyệt hết mà không thấy
}
// create a node at begining (head) use while to move to next node until finall node
int priority_enqueue_event(SecurityEvent** head, SecurityEvent** tail, int id, const char* type, int severity) {
    if (find_event_by_id(*head, id) != NULL) {
        printf("[ERROR] ID %d already exists!\n", id);
        return FAILURE;
    }

    SecurityEvent* newNode = (SecurityEvent*)malloc(sizeof(SecurityEvent));// Xin Hệ điều hành cấp một vùng nhớ (RAM) bằng kích thước của cấu trúc SecurityEvent
    if (newNode == NULL) {
        printf("[ERROR] Node Memory Allocation Failed!\n");
        return FAILURE;// Đề phòng RAM máy tính bị đầy
    }

    // Xin thêm RAM riêng cho cái tên chuỗi (threat_type)
    // Tại sao +1? Vì chuỗi trong C luôn cần 1 byte cuối cùng để chứa ký tự kết thúc '\0'
    newNode->threat_type = (char*)malloc(strlen(type) + 1);
    if (newNode->threat_type == NULL) {
        free(newNode);// BƯỚC SỐNG CÒN: Nếu xin RAM cho chuỗi thất bại, phải trả lại phần RAM của newNode đã xin ở trên để chống rò rỉ.
        printf("[ERROR] String Memory Allocation Failed!\n");
        return FAILURE;
    }
    strcpy(newNode->threat_type, type);// Copy nội dung chữ vào vùng RAM vừa xin

    newNode->event_id = id;
    newNode->severity_level = severity;
    newNode->next = NULL;

    time_t t = time(NULL);// Lấy số giây tính từ 1/1/1970
    struct tm tm = *localtime(&t); // Ép về múi giờ địa phương

    // In gộp các con số vào chuỗi newNode->timestamp theo format [YYYY-MM-DD HH:MM:SS]
    // +1900 và +1 là quy tắc bắt buộc của thư viện time.h trong C
    sprintf(newNode->timestamp, "[%d-%02d-%02d %02d:%02d:%02d]",
            tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);

    // Trường hợp 1: Danh sách đang trống, Node mới nghiễm nhiên làm Head và Tail.
    if (is_empty(*head)) {
        *head = newNode;
        *tail = newNode;
        return SUCCESS;
    }

    // Trường hợp 2: Sự kiện Khẩn cấp (Mức 3).
    // Nếu Node đầu tiên hiện tại có mức < 3, Node mới này sẽ cướp vị trí Head.
    if (newNode->severity_level == 3 && (*head)->severity_level < 3) {
        newNode->next = *head;
        *head = newNode;
        return SUCCESS;
    }

    // Trường hợp 3: Chèn theo thứ tự
    SecurityEvent* current = *head;
    // Vòng lặp này sẽ chạy qua các Node. Nó sẽ DỪNG LẠI khi gặp một Node có mức độ
    // nhỏ hơn mức độ của Node mới (VD: Đang duyệt mức 2 thì gặp mức 1 -> Dừng lại để chèn vào giữa).
    // Dấu >= đảm bảo tính FIFO: Cùng mức ưu tiên thì ai đến trước đứng trước.
    while (current->next != NULL && current->next->severity_level >= newNode->severity_level) {
        current = current->next;
    }

    // Tiến hành chèn Node mới vào đằng sau con trỏ current
    newNode->next = current->next;
    current->next = newNode;

    if (newNode->next == NULL) {
        *tail = newNode;
    }

    return SUCCESS;
}

int remove_false_positive(SecurityEvent** head, SecurityEvent** tail, int target_id) {
    if (target_id <= 0) {
        printf("[ERROR] Invalid ID format!\n");
        return FAILURE;
    }

    if (is_empty(*head)) {
        printf("[INFO] Queue is empty!\n");
        return FAILURE;
    }

    if ((*head)->event_id == target_id) {
        SecurityEvent* temp = *head;// Giữ lại địa chỉ Head cũ
        *head = (*head)->next;// Dời Head sang Node số 2
        if (*head == NULL) {
            *tail = NULL;
        }
        free(temp->threat_type);// GIẢI PHÓNG TỪ TRONG RA NGOÀI: Xóa chuỗi trước
        free(temp);// Xóa cái vỏ vỏ Node sau
        printf(">> Removed false positive ID %d!\n", target_id);
        return SUCCESS;
    }

    SecurityEvent* prev = *head;// Con trỏ đi sau
    SecurityEvent* current = (*head)->next;// Con trỏ đi trước

    // current làm nhiệm vụ dò đường tìm ID
    while (current != NULL && current->event_id != target_id) {
        prev = current;// prev bước lên vị trí của current
        current = current->next;// current bước lên 1 bước
    }

    if (current == NULL) {
        printf("[ERROR] False positive ID not found!\n");
        return FAILURE;
    }

    prev->next = current->next;// Khi tìm thấy (thoát vòng lặp), dùng prev để bắc cầu vượt qua mặt current

    // Nếu current tình cờ là Node cuối cùng, phải cập nhật lại Tail
    if (current == *tail) {
        *tail = prev;
    }

    // Tiêu diệt current
    free(current->threat_type);
    free(current);
    printf(">> Removed false positive ID %d!\n", target_id);

    return SUCCESS;
}

int process_next_event(SecurityEvent** head, SecurityEvent** tail) {
    if (is_empty(*head)) {
        printf("\n[INFO] System secure. No active threats.\n");
        return FAILURE;
    }

    SecurityEvent* target_node = *head; // Lấy Node ưu tiên cao nhất (nằm ở Head)

    printf("\n=== PROCESSING EVENT ===\n");
    printf("- Mitigating ID: %d\n", target_node->event_id);
    printf("- Timestamp: %s\n", target_node->timestamp);
    printf("- Threat Type: %s\n", target_node->threat_type);

    *head = (*head)->next;// Cắt Node đó ra khỏi danh sách bằng cách dời Head đi
    if (*head == NULL) {
        *tail = NULL;
    }

    // Giải phóng bộ nhớ khắt khe để không rò rỉ RAM
    free(target_node->threat_type);
    free(target_node);

    printf(">> Threat neutralized!\n");
    return SUCCESS;
}

void display_active_threats(SecurityEvent* head) {
    if (is_empty(head)) {
        printf("\n[DASHBOARD] Queue is empty. Status: SECURE.\n");
        return;
    }

    // Cú pháp %-5s, %-22s dùng để căn lề trái (dấu -) và ép độ rộng cột là 5, 22 ký tự.
    // Việc này giúp bảng in ra Console vuông vức, các cột thẳng tắp với nhau.
    printf("\n--------------------------------------------------------------\n");
    printf("%-5s | %-22s | %-15s | %s\n", "ID", "Timestamp", "Threat Type", "Severity");
    printf("--------------------------------------------------------------\n");

    SecurityEvent* current = head;
    while (current != NULL) {
        printf("%-5d | %-22s | %-15s | %d\n",
               current->event_id, current->timestamp, current->threat_type, current->severity_level);
        current = current->next;
    }
    printf("--------------------------------------------------------------\n");
}

int clear_all_events(SecurityEvent** head, SecurityEvent** tail) {
    SecurityEvent* current = *head;
    SecurityEvent* next_node;

    while (current != NULL) {
        // TẠI SAO PHẢI CÓ BIẾN next_node?
        // Nếu bạn gọi free(current) luôn, biến current bị hủy, bạn sẽ bị MẤT DẤU
        // không biết đường đi đến current->next nữa (Gây lỗi Segmentation Fault).
        // Nên phải lưu lại đường đi vào biến next_node trước khi nổ mìn phá cầu.
        next_node = current->next;
        free(current->threat_type);
        free(current);
        current = next_node;// Dời sang Node tiếp theo để tiếp tục vòng lặp
    }

    *head = NULL;
    *tail = NULL;
    return SUCCESS;
}
