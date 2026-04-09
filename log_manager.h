#ifndef LOG_MANAGER_H
#define LOG_MANAGER_H

#include "event_queue.h"

int load_raw_logs(SecurityEvent** head, SecurityEvent** tail, const char* filename);//Doc du lieu tu file .csv va chuyen doi thanh Danh sach lien ket tren RAM.
int save_incident_report(SecurityEvent* head, const char* filename);//Duyet toan bo Danh sach lien ket va ghi lai trang thai vao file .csv.

#endif
