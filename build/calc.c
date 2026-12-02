#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    unsigned long a, b, r;
    if (argc < 3) return 1;
    a = strtoul(argv[1], 0, 16);
    b = strtoul(argv[2], 0, 16);
    if (argc > 3 && argv[3][0] == '-')
        r = a - b;
    else
        r = a + b;
    printf("0x%lx\n", r);
    return 0;
}
