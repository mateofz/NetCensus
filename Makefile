CXX = g++
CXXFLAGS = -Wall -O2
LDFLAGS = -lpcap
SRC = src/netcensus.cpp $(wildcard src/lib/*)
OUT = build/netcensus
all: $(OUT)
$(OUT): $(SRC)
	mkdir -p build
	$(CXX) $(CXXFLAGS) $(SRC) $(LDFLAGS) -o $(OUT)
clean:
	rm -f $(OUT)

