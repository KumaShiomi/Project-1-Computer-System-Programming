#ifndef EVENT_QUEUE_H
#define EVENT_QUEUE_H
// Dinh nghia cac hang so trang thai de code de doc hon
#define SUCCESS 1
#define FAILURE 0

typedef struct SecurityEvent {
    int event_id; // ID duy nhat cua su kien
    char timestamp[25]; // Chuoi chua thoi gian xay ra su kien
    char* threat_type; // Con tro kieu char de cap phat bo nho dong cho ten moi de doa
    int severity_level; // Muc do uu tien (1: Thap, 2: Trung binh, 3: Khan cap)
    struct SecurityEvent* next; // Con tro tro den Node ke tiep trong hang doi
} SecurityEvent;

int is_empty(SecurityEvent* head);// Kiem tra hang doi co dang trong hay khong
SecurityEvent* find_event_by_id(SecurityEvent* head, int id);// Tim kiem mot su kien trong danh sach dua tren ID

// Them mot su kien moi vao hang doi dua tren muc do uu tien (Priority Enqueue)
// Dung con tro cap 2 de co the cap nhat truc tiep Head va Tail tai ham main
int priority_enqueue_event(SecurityEvent** head, SecurityEvent** tail, int id, const char* type, int severity);

int process_next_event(SecurityEvent** head, SecurityEvent** tail);// Lay su kien uu tien cao nhat ra khoi hang doi de xu ly (Dequeue)
int remove_false_positive(SecurityEvent** head, SecurityEvent** tail, int id);// Xoa mot su kien khoi danh sach (dung trong truong hop bao dong gia)
void display_active_threats(SecurityEvent* head);// Hien thi toan bo cac su kien dang cho xu ly ra man hinh
int clear_all_events(SecurityEvent** head, SecurityEvent** tail);// Giai phong toan bo bo nho RAM da cap phat cho danh sach truoc khi thoat chuong trinh

#endif
