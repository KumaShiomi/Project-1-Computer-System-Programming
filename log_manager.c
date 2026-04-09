#include <stdio.h> // Cung cấp các hàm thao tác với File (FILE, fopen, fclose, fgets, fprintf)
#include <stdlib.h>// Cung cấp các hàm hệ thống (nếu cần)
#include <string.h>// xử lý các chuỗi ký tự ID, Timestamp, Type
#include "log_manager.h" // Nạp các nguyên mẫu hàm (prototypes) để đảm bảo tính nhất quán

int load_raw_logs(SecurityEvent** head, SecurityEvent** tail, const char* filename) {
    FILE* file = fopen(filename, "r");// Mo file o che do doc (r - Read).

    // Kiem tra an toan: Neu file khong ton tai (lan dau chay), he thong van chay tiep voi danh sach rong.
    if (file == NULL) {
        printf("[INFO] Log file '%s' not found, starting fresh.\n", filename);
        return FAILURE;
    }

    char line[256];// Mảng tạm để chứa từng dòng văn bản đọc được từ file
    int count = 0; // Bien dem so luong su kien nap thanh cong tu file.

    if (fgets(line, sizeof(line), file) == NULL)     //đọc dòng tiêu đề và loại bỏ nó để không bị dính là data
    {
        fclose(file);
        return FAILURE;
    }

    // VONG LAP DOC TUNG DONG (Loop until End-of-File).
    while (fgets(line, sizeof(line), file)) {
        int id, severity;
        char timestamp[50], threat_type[100];

        /* KY THUAT SSANF (PARSING):
         * %d: Doc so nguyen ID.
         * %49[^,]: Doc toi da 49 ky tu cho den khi gap dau phay thi dung (bao ve mang timestamp[50]).
         * %99[^,]: Doc toi da 99 ky tu loai tan cong (bao ve mang threat_type[100], tranh Buffer Overflow).
         * [^,]: Scanset nay giup doc duoc chu co dau cach (vi du: "AI Phishing") ma %s khong lam duoc.
         */

        int read_status = sscanf(line, "%d,%49[^,],%99[^,],%d", &id, timestamp, threat_type, &severity);

        // Kiem tra tinh hop le: Chi nap vao RAM khi doc du ca 4 truong du lieu.
        if (read_status == 4) {
            priority_enqueue_event(head, tail, id, threat_type, severity);// Goi ham priority_enqueue_event de tu dong sap xep thu tu uu tien khi nap du lieu.
            count++;
        } else {
            printf("[WARNING] Skipped malformed data line.\n");
            continue;
        }
    }

    // BAT BUOC: Dong file de giai phong tai nguyen cho he dieu hanh.
    fclose(file);
    printf(">> Loaded %d events from history.\n", count);
    return SUCCESS;
}

int save_incident_report(SecurityEvent* head, const char* filename) {
    // Mo file o che do ghi (w - Write).
    // Luu y: "w" se xoa sach noi dung cu de ghi moi, dam bao file luon khop voi RAM.
    FILE* file = fopen(filename, "w");
    if (file == NULL) {
        printf("[ERROR] Cannot write to report file.\n");
        return FAILURE;
    }

    // GHI DONG TIEU DE (HEADER) theo chuan CSV de co the mo bang Excel.
    fprintf(file, "id,timestamp,threat_type,severity\n");

    // DUYET DANH SACH LIEN KET (Traversal).
    SecurityEvent* current = head;
    while (current != NULL) {
        fprintf(file, "%d,%s,%s,%d\n",
                current->event_id, current->timestamp, current->threat_type, current->severity_level);// Ghi cac gia tri cua Node vao file, ngan cach boi dau phay (,).
        current = current->next;// Nhay sang Node tiep theo.
    }

    // đónng file de hoan tat qua trinh luu du lieu xuong disk.
    fclose(file);
    printf(">> System state saved to disk.\n");
    return SUCCESS;
}
