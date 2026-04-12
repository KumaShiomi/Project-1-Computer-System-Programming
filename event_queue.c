#include <stdio.h>      //Standard I/O functions (printf, sprintf)
#include <stdlib.h>     //CORE: Provides dynamic memory allocation (malloc, free)
#include <string.h>     //String manipulation functions (strlen, strcpy)
#include <time.h>       //Retrieve real-time system clock
#include "event_queue.h" //Include the struct definition so this file understands SecurityEvent

//Check if the priority queue is empty
int is_empty(SecurityEvent* head) {
    return head == NULL;
}

//Perform a linear search to find a specific node by its ID
SecurityEvent* find_event_by_id(SecurityEvent* head, int id) {
    SecurityEvent* current = head;
    while (current != NULL) {
        if (current->event_id == id) {
            return current;  //Stop and return the memory address if found
        }
        current = current->next; //Traverse to the next node
    }
    return NULL; //Return NULL if the end of the list is reached without a match
}

//Enqueue a new event based on its severity level (Priority Queue Logic)
int priority_enqueue_event(SecurityEvent** head, SecurityEvent** tail, int id, const char* type, int severity) {
    //Unique ID Validation: Ensure no duplicate IDs enter the system
    if (find_event_by_id(*head, id) != NULL) {
        printf("[ERROR] ID %d already exists!\n", id);
        return FAILURE;
    }

    //Request OS to allocate heap memory for the new SecurityEvent node
    SecurityEvent* newNode = (SecurityEvent*)malloc(sizeof(SecurityEvent));
    if (newNode == NULL) {
        printf("[ERROR] Node Memory Allocation Failed!\n");
        return FAILURE; //Prevent crash if RAM is full
    }

    //Allocate exact memory for the threat_type string
    //Why +1? In C, a string always requires 1 extra byte for the null terminator '\0'
    newNode->threat_type = (char*)malloc(strlen(type) + 1);
    if (newNode->threat_type == NULL) {
        free(newNode); //CRITICAL: Free the previously allocated node to prevent memory leaks
        printf("[ERROR] String Memory Allocation Failed!\n");
        return FAILURE;
    }
    strcpy(newNode->threat_type, type); //Safely copy the string data

    newNode->event_id = id;
    newNode->severity_level = severity;
    newNode->next = NULL;

    //Generate real-time timestamp
    time_t t = time(NULL); //Seconds since Unix Epoch (Jan 1, 1970)
    struct tm tm = *localtime(&t); //Convert to local time zone

    //Format timestamp as [YYYY-MM-DD HH:MM:SS]
    //+1900 for year and +1 for month are standard C library requirements
    sprintf(newNode->timestamp, "[%d-%02d-%02d %02d:%02d:%02d]",
            tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);

    //Case 1: Queue is empty. The new node becomes both Head and Tail.
    if (is_empty(*head)) {
        *head = newNode;
        *tail = newNode;
        return SUCCESS;
    }

    //Case 2: Highest Priority or Higher Priority than current Head.
    //Replace the Head if the new node's severity is strictly GREATER than the current Head's severity.
    if (newNode->severity_level > (*head)->severity_level) {
        newNode->next = *head;
        *head = newNode;

        //Edge case: Update tail if the list previously had only 1 element
        if (newNode->next->next == NULL) {
            *tail = newNode->next;
        }
        return SUCCESS;
    }

    //Case 3: Insert in the middle or at the end (FIFO for same priority)
    SecurityEvent* current = *head;

    //Traverse the list until we find a node with a LOWER priority than the new node.
    //The ">=" ensures FIFO behavior: elements arriving later with the same priority stay behind.
    while (current->next != NULL && current->next->severity_level >= newNode->severity_level) {
        current = current->next;
    }

    //Insert the new node right after the 'current' node
    newNode->next = current->next;
    current->next = newNode;

    //Update the Tail pointer if inserted at the very end
    if (newNode->next == NULL) {
        *tail = newNode;
    }

    return SUCCESS;
}

//Remove a specific node from the linked list (Used for False Positives)
int remove_false_positive(SecurityEvent** head, SecurityEvent** tail, int target_id) {
    if (target_id <= 0) {
        printf("[ERROR] Invalid ID format!\n");
        return FAILURE;
    }

    if (is_empty(*head)) {
        printf("[INFO] Queue is empty!\n");
        return FAILURE;
    }

    //Case A: The target node is at the Head
    if ((*head)->event_id == target_id) {
        SecurityEvent* temp = *head; //Store the old Head's address
        *head = (*head)->next;       //Shift Head to the second node

        if (*head == NULL) {
            *tail = NULL; //Reset Tail if the list becomes empty
        }

        free(temp->threat_type); //FREE INSIDE OUT: Always free the dynamically allocated string first
        free(temp);              //Then free the node structure
        printf(">> Removed false positive ID %d!\n", target_id);
        return SUCCESS;
    }

    //Case B: The target node is in the middle or at the end (Two-pointer technique)
    SecurityEvent* prev = *head;             //Trailing pointer
    SecurityEvent* current = (*head)->next;  //Leading pointer

    //Traverse until the ID is found or end of list is reached
    while (current != NULL && current->event_id != target_id) {
        prev = current;         //Move prev forward
        current = current->next; //Move current forward
    }

    if (current == NULL) {
        printf("[ERROR] False positive ID not found!\n");
        return FAILURE;
    }

    //Bridge over the target node to disconnect it from the list
    prev->next = current->next;

    //Update Tail if the deleted node was the last one
    if (current == *tail) {
        *tail = prev;
    }

    //Destroy the disconnected node
    free(current->threat_type);
    free(current);
    printf(">> Removed false positive ID %d!\n", target_id);

    return SUCCESS;
}

//Dequeue: Remove and process the highest priority event (Always at the Head)
int process_next_event(SecurityEvent** head, SecurityEvent** tail) {
    if (is_empty(*head)) {
        printf("\n[INFO] System secure. No active threats.\n");
        return FAILURE;
    }

    SecurityEvent* target_node = *head; // Grab the highest priority node

    printf("\n=== PROCESSING EVENT ===\n");
    printf("- Mitigating ID: %d\n", target_node->event_id);
    printf("- Timestamp: %s\n", target_node->timestamp);
    printf("- Threat Type: %s\n", target_node->threat_type);

    //Disconnect the Head node
    *head = (*head)->next;
    if (*head == NULL) {
        *tail = NULL;
    }

    //Strict memory cleanup to prevent leaks
    free(target_node->threat_type);
    free(target_node);

    printf(">> Threat neutralized!\n");
    return SUCCESS;
}

//Display the dashboard
void display_active_threats(SecurityEvent* head) {
    if (is_empty(head)) {
        printf("\n[DASHBOARD] Queue is empty. Status: SECURE.\n");
        return;
    }

    //Formatting: %-5s means left-aligned with a fixed width of 5 characters.
    //This ensures perfectly straight columns in the console output.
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

//Memory Cleanup: Traverse and free all nodes before program termination
int clear_all_events(SecurityEvent** head, SecurityEvent** tail) {
    SecurityEvent* current = *head;
    SecurityEvent* next_node;

    while (current != NULL) {
        //WHY DO WE NEED next_node?
        //If we call free(current) directly, the memory is destroyed, and we LOSE
        //access to current->next, causing a Segmentation Fault (Dangling Pointer).
        //Therefore, we must save the route to the next node before blowing up the bridge.
        next_node = current->next;

        //Debugging trace to prove successful memory deallocation
        printf("   -> [MEMORY CLEARED] Freed RAM for Event ID: %d\n", current->event_id);

        free(current->threat_type);
        free(current);

        current = next_node; //Move to the saved node
    }

    *head = NULL;
    *tail = NULL;
    return SUCCESS;
}
