// Leak detection is not the bug class this integration fuzzes for; ASan's memory-safety checks and UBSan stay on.
int __lsan_is_turned_off(void) { return 1; }
