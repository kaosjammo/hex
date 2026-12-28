// Verify both destructor execution and restored control flow across SEH.
struct Guard {
    int *counter;
    ~Guard() { ++*counter; }
};

__declspec(noinline) void raise_value(int *counter, int value)
{
    Guard guard{counter};
    throw value;
}

int main()
{
    int count = 0;
    for (int i = 1; i <= 16; ++i) {
        try {
            raise_value(&count, i);
            return 1;
        } catch (int value) {
            if (value != i || count != i) return 2;
        }
    }
    return 0;
}
