CXX = g++
CXXFLAGS = -std=c++17 -O2 -Wall
LDFLAGS = -lcryptopp

TARGET = hash_prog
SRCS = main.cpp

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

clean:
	rm -f $(TARGET) *.o
