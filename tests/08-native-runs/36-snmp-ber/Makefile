CONTIKI_PROJECT = test-snmp-ber
all: $(CONTIKI_PROJECT)

TARGET = native

PROJECTDIRS += $(CONTIKI)/os/net/app-layer/snmp
PROJECT_SOURCEFILES += snmp-ber.c

MODULES += os/services/unit-test

CONTIKI = ../../..
include $(CONTIKI)/Makefile.include
