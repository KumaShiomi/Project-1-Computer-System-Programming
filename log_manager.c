#include <stdio.h>   //Provides functions for File I/O operations (FILE, fopen, fclose, fgets, fprintf)
#include <stdlib.h>  //Provides system functions (if needed)
#include <string.h>  //Essential for manipulating character strings like ID, Timestamp, Type
#include "log_manager.h" //Includes function prototypes to ensure consistency

//Load data from the CSV file and populate the Linked List in RAM
int load_raw_logs(SecurityEvent** head, SecurityEvent** tail, const char* filename) {
    //Open the file in read mode ("r" - Read)
    FILE* file = fopen(filename, "r");

    // Safety Check: If the file does not exist (e.g., first run), the system continues with an empty list.
    if (file == NULL) {
        printf("[INFO] Log file '%s' not found, starting fresh.\n", filename);
        return FAILURE;
    }

    char line[256]; //Temporary buffer to hold each line of text read from the file
    int count = 0;  //Counter for the number of events successfully loaded

    //Read the header line and discard it to prevent it from being processed as data
    if (fgets(line, sizeof(line), file) == NULL) {
        fclose(file);
        return FAILURE;
    }

    //LINE-BY-LINE READING LOOP (Iterate until End-of-File)
    while (fgets(line, sizeof(line), file)) {
        int id, severity;
        char timestamp[50], threat_type[100];

        /* SSCANF TECHNIQUE (PARSING):
         * %d: Parse an integer ID.
         * %49[^,]: Read up to 49 characters until a comma is encountered (protects timestamp[50] buffer).
         * %99[^,]: Read up to 99 characters for the threat type (protects threat_type[100], prevents Buffer Overflow).
         * [^,]: This Scanset allows reading strings containing spaces (e.g., "AI Phishing"), which %s cannot do.
         */
        int read_status = sscanf(line, "%d,%49[^,],%99[^,],%d", &id, timestamp, threat_type, &severity);

        //Validation Check: Only insert into RAM if all 4 data fields were successfully read
        if (read_status == 4) {
            //Call priority_enqueue_event to automatically sort by priority upon insertion
            priority_enqueue_event(head, tail, id, threat_type, severity);
            count++;
        } else {
            //Skip lines with formatting errors or missing data
            printf("[WARNING] Skipped malformed data line.\n");
            continue;
        }
    }

    //MANDATORY: Close the file to release system resources
    fclose(file);
    printf(">> Loaded %d events from history.\n", count);
    return SUCCESS;
}

//Save the entire state of the Linked List from RAM to the CSV file
int save_incident_report(SecurityEvent* head, const char* filename) {
    FILE* file = fopen(filename, "w");
    if (file == NULL) {
        printf("[ERROR] Cannot write to report file.\n");
        return FAILURE;
    }

    // WRITE HEADER LINE
    fprintf(file, "id,timestamp,threat_type,severity\n");

    SecurityEvent* current = head;
    while (current != NULL) {
        // Corrected fprintf with all arguments and closing parenthesis
        fprintf(file, "%d,%s,%s,%d\n",
                current->event_id, 
                current->timestamp, 
                current->threat_type, 
                current->severity_level);
        current = current->next;
    }

    fclose(file);
    return SUCCESS;
}
