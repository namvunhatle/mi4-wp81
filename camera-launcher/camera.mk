include app/Wp81Core/local.mk
CAM := $(abspath $(dir $(firstword $(MAKEFILE_LIST))))
camera: $(O)/overlay.json
	llvm-lib /machine:arm /def:$(CAM)/shell.def /out:$(CAM)/shell.lib
	clang-cl $(FLAGS) /clang:-ivfsoverlay /clang:$(O)/overlay.json /EHsc /clang:-emit-llvm /std:c++20 /bigobj /Fo$(CAM)/Camera.bc $(CAM)/Camera.cpp
	opt -passes=lower-invoke,simplifycfg $(CAM)/Camera.bc -o $(CAM)/Camera.opt
	llc -filetype=obj $(CAM)/Camera.opt -o $(CAM)/Camera.obj
	lld-link /out:$(CAM)/Camera.exe /opt:ref /opt:icf /appcontainer /subsystem:windows,6.02 /machine:arm /dynamicbase /nxcompat /manifest:no /libpath:$(ROOT)/crt/lib/aarch /libpath:$(ROOT)/sdk/lib/ucrt/aarch /libpath:$(ROOT)/sdk/lib/um/aarch $(CAM)/Camera.obj $(CAM)/shell.lib $(LIB) uuid.lib $(addprefix /nodefaultlib:,$(addsuffix .lib,$(NO)))
	cd $(CAM) && zip -q CameraMi4.xap Camera.exe WMAppManifest.xml Assets/*.png
