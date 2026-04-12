#ifndef LOG_MANAGER_H
#define LOG_MANAGER_H
//Include the event queue header so this module understands the SecurityEvent node structure
#include "event_queue.h"

/**
 * [DATA RESTORATION]
 * Reads historical data from a .csv file and reconstructs the Priority Linked List in RAM.
 * Uses double pointers (**head, **tail) to initialize or update the list directly in the main function.
 * head: Address of the head pointer of the queue.
 * tail: Address of the tail pointer of the queue.
 * filename: The path/name of the source CSV file (e.g., "incident_report.csv").
 */
int load_raw_logs(SecurityEvent** head, SecurityEvent** tail, const char* filename);

/**
 * [DATA PERSISTENCE]
 * Traverses the entire Linked List and serializes the current system state into a .csv file.
 * head: The head pointer of the list to start the traversal.
 * filename: The path/name of the destination CSV file (will overwrite existing data).
 */
int save_incident_report(SecurityEvent* head, const char* filename);
#endif
