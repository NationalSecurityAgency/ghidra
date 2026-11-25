#include <stdio.h>

extern "C" int add(int a, int b);

int main(void) {
    int r = add(2, 3);
    printf("add(2,3) = %d\n", r);
    return r == 5 ? 0 : 1;
}
