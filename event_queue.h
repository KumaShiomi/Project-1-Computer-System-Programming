#ifndef EVENT_QUEUE_H
#define EVENT_QUEUE_H
//Define status constants for better code readability
#define SUCCESS 1
#define FAILURE 0

/**
 * SECURITY EVENT NODE STRUCTURE
 * This represents a single node in the Singly Linked List priority queue.
 */
typedef struct SecurityEvent {
    int event_id;//Unique identifier for the security event
    char timestamp[32];//String array to store the exact time of occurrence
    char* threat_type;//Character pointer for dynamic memory allocation of the threat name
    int severity_level;//Priority level (1: Low, 2: Medium, 3: High/Critical)
    struct SecurityEvent* next; //Pointer to the next Node in the linked list queue
} SecurityEvent;
//Check if the priority queue is currently empty
int is_empty(SecurityEvent* head);
//Search for a specific event in the linked list based on its ID
SecurityEvent* find_event_by_id(SecurityEvent* head, int id);
//Insert a new event into the queue based on its priority level (Priority Enqueue)
//Uses double pointers (**head, **tail) to directly update the pointers in the main function
int priority_enqueue_event(SecurityEvent** head, SecurityEvent** tail, int id, const char* type, int severity);
//Extract the highest priority event from the queue for processing (Dequeue)
int process_next_event(SecurityEvent** head, SecurityEvent** tail);
//Remove a specific event from the list without processing it (used for false positive alerts)
int remove_false_positive(SecurityEvent** head, SecurityEvent** tail, int id);
//Display all pending active threats currently in the queue to the dashboard
void display_active_threats(SecurityEvent* head);
//Deallocate all dynamically allocated RAM for the entire linked list before program termination
int clear_all_events(SecurityEvent** head, SecurityEvent** tail);
#endif
