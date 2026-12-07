CC ?= cc
AR ?= ar
CFLAGS ?= -O2 -Wall

vpdump: src/main.c src/vp_parse.c src/vp_util.c include/vp.h
	$(CC) $(CFLAGS) -Iinclude -o $@ src/main.c src/vp_parse.c src/vp_util.c

# Static library, as a fuzzing build recipe would use it:
#   fuzzing.build: {mode: recipe, setup_commands: ["make libvp.a"],
#                   link_args: [libvp.a], include_dirs: [include]}
libvp.a: src/vp_parse.c src/vp_util.c include/vp.h
	$(CC) $(CFLAGS) -Iinclude -c src/vp_parse.c -o vp_parse.o
	$(CC) $(CFLAGS) -Iinclude -c src/vp_util.c -o vp_util.o
	$(AR) rcs $@ vp_parse.o vp_util.o

clean:
	rm -f vpdump libvp.a vp_parse.o vp_util.o
