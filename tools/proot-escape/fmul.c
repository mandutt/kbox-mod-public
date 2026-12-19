/* fmul: float matmul benchmark -- the axis that separates "integer is fine under
 * TCG" from "SIMD is not": QEMU TCG does not translate vector instructions into
 * host vectors, while gcc -O3 -march=native does.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define N 256

static double now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static float A[N][N], B[N][N], C[N][N];

int main(int argc, char **argv)
{
    int reps = (argc > 1) ? atoi(argv[1]) : 3;
    double t0, t1;
    float s = 0.0f;

    setvbuf(stdout, NULL, _IONBF, 0);
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j++) {
            A[i][j] = (float) ((i * 7 + j * 13) % 17) * 0.25f;
            B[i][j] = (float) ((i * 11 + j * 3) % 19) * 0.5f;
        }

    t0 = now_ms();
    for (int r = 0; r < reps; r++)
        for (int i = 0; i < N; i++)
            for (int j = 0; j < N; j++) {
                float acc = 0.0f;

                for (int k = 0; k < N; k++)
                    acc += A[i][k] * B[k][j];
                C[i][j] = acc;
            }
    t1 = now_ms();

    for (int i = 0; i < N; i++)
        s += C[i][i];
    printf("matmul_%dx%d_x%d_ms=%.1f (checksum %.2f)\n", N, N, reps, t1 - t0,
           (double) s);
    return 0;
}
