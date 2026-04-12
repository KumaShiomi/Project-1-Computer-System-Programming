#include <stdio.h>      //Standard I/O library for console interaction (printf, scanf)
#include <stdlib.h>     //Standard library for memory management (malloc, free)
#include <string.h>     //String manipulation functions
#include "event_queue.h" //Includes the structural definitions and queue logic
#include "log_manager.h" //Includes the File I/O management logic

//Display the interactive User Interface
void print_menu() {
    printf("\n=========================================\n");
    printf("     SECURITY EVENT MANAGER (SIEM)       \n");
    printf("=========================================\n");
    printf("1. Show Dashboard (Active Threats)\n");
    printf("2. Add Manual Alert\n");
    printf("3. Process Highest Priority Threat\n");
    printf("4. Remove False Positive (by ID)\n");
    printf("5. Save Report (CSV) & Exit\n");
    printf("Your choice: ");
}

//CRITICAL UTILITY: Input Buffer Flusher
//Prevents input skipping by consuming leftover characters (like '\n' from the Enter key)
void clear_input_buffer() {
    int c;
    while ((c = getchar()) != '\n' && c != EOF);
}

int main() {
    //Initialize the Priority Queue as completely empty
    SecurityEvent* queue_head = NULL;
    SecurityEvent* queue_tail = NULL;

    printf("\n[SYSTEM BOOT] Starting...\n");

    //DATA PERSISTENCE: Restore previous system state from the disk to RAM upon booting
    //We pass the addresses (&) so the function can modify the actual head/tail pointers
    load_raw_logs(&queue_head, &queue_tail, "incident_report.csv");

    int choice;
    //The Main Application Loop
    do {
        print_menu();

        //INPUT VALIDATION: Ensure the user inputs an integer, not a character/string
        if (scanf("%d", &choice) != 1) {
            printf("[ERROR] Please enter a valid number!\n");
            clear_input_buffer(); // Clear the invalid string to prevent an infinite loop
            choice = 0;
            continue;
        }
        clear_input_buffer(); // Clean up the trailing '\n' after a successful number input

        //Process the user's choice
        switch (choice) {
            case 1:
                //Traverse the linked list and print the formatted table
                display_active_threats(queue_head);
                break;

            case 2: {
                int id, severity;
                char type[100];

                //STEP 1: Input the Event ID
                printf("Enter Event ID (Integer > 0): ");
                if (scanf("%d", &id) != 1) {
                    printf("[ERROR] Invalid ID.\n");
                    clear_input_buffer();
                    break;
                }
                clear_input_buffer(); // Clean up immediately after reading the number

                //STEP 2: Input the Threat Type (String)
                //Positioned BEFORE Severity to avoid buffer interference from failed integer inputs
                printf("Enter Threat Type (e.g., Malware_AI): ");
                //SCANSET FIX: " %99[^\n]" reads up to 99 characters including spaces until 'Enter' is pressed.
                //The leading space in the format string safely ignores any leftover whitespaces.
                scanf(" %99[^\n]", type);
                clear_input_buffer();

                //STEP 3: Input the Severity with a strict Validation Loop
                while (1) {
                    printf("Enter Severity (1-Low, 2-Med, 3-High): ");
                    //Catch non-integer inputs
                    if (scanf("%d", &severity) != 1) {
                        printf("[ERROR] Invalid input. Please enter a number (1, 2, or 3).\n");
                        clear_input_buffer();
                        continue; // Force the user to try again
                    }
                    clear_input_buffer();

                    //Boundary Check
                    if (severity >= 1 && severity <= 3) {
                        break; // Valid input, break out of the infinite loop
                    } else {
                        printf("[ERROR] Severity must be between 1 and 3!\n");
                    }
                }

                //STEP 4: Package the validated data and insert it into the Priority Queue
                if (priority_enqueue_event(&queue_head, &queue_tail, id, type, severity) == SUCCESS) {
                    printf(">> Alert successfully added!\n");
                }
                break;
            }
            case 3:
                //DEQUEUE: Extract the highest priority element (the Head) from RAM and process it
                process_next_event(&queue_head, &queue_tail);
                break;

            case 4: {
                int id;
                printf("Enter False Positive Event ID to remove: ");
                if (scanf("%d", &id) != 1) {
                    printf("[ERROR] Invalid ID.\n");
                    clear_input_buffer();
                    break;
                }
                //Two-pointer deletion technique
                remove_false_positive(&queue_head, &queue_tail, id);
                break;
            }
            case 5:
                printf("\n[SHUTDOWN] Closing system...\n");

                //SYSTEM SHUTDOWN PROTOCOL: Save -> Free -> Exit

                //1. Serialization: Write the entire current RAM state into the CSV file for permanent storage
                save_incident_report(queue_head, "incident_report.csv");

                //2. Strict Memory Cleanup: Deallocate every node to return memory to the OS (Prevent Memory Leaks)
                clear_all_events(&queue_head, &queue_tail);

                printf(">> Memory cleared.\n");
                printf("System safely shut down. Goodbye!\n");
                break;

            default:
                if(choice != 0) {
                    printf("Invalid choice. Please select 1-5.\n");
                }
        }
    } while (choice != 5);

    return 0; //Return 0 indicates successful execution to the operating system
}
