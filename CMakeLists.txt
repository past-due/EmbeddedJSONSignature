cmake_minimum_required (VERSION 3.16...3.31)
project (EmbeddedJSONSignature LANGUAGES C CXX)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

option(EMBEDDEDJSONSIGNATURE_VERIFY_ONLY "Leave out signing (no ML-DSA key generation, signing or randomness)" OFF)

find_package(Sodium 1.0.14 REQUIRED)

# ML-DSA-65: a private copy of mldsa-native, built as a single unit through src/mldsa/ejsig_mldsa.c
# (which #includes mldsa_native.c). Only the ejsig_mldsa65_* wrappers have external linkage.
set(EJSIG_MLDSA_NATIVE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/3rdparty/mldsa-native/mldsa")
if (NOT EXISTS "${EJSIG_MLDSA_NATIVE_DIR}/mldsa_native.c")
	message(FATAL_ERROR "mldsa-native is missing - run: git submodule update --init")
endif()
add_library(EmbeddedJSONSignature_mldsa OBJECT "src/mldsa/ejsig_mldsa.c")
target_compile_definitions(EmbeddedJSONSignature_mldsa PRIVATE "MLD_CONFIG_FILE=\"ejsig_mldsa_config.h\"")
target_include_directories(EmbeddedJSONSignature_mldsa PRIVATE
	"${CMAKE_CURRENT_SOURCE_DIR}/src/mldsa"
	"${EJSIG_MLDSA_NATIVE_DIR}"
)
set_target_properties(EmbeddedJSONSignature_mldsa PROPERTIES C_VISIBILITY_PRESET hidden)
if (EMBEDDEDJSONSIGNATURE_VERIFY_ONLY)
	target_compile_definitions(EmbeddedJSONSignature_mldsa PRIVATE EJSIG_MLDSA_VERIFY_ONLY)
else()
	target_link_libraries(EmbeddedJSONSignature_mldsa PRIVATE unofficial-sodium::sodium) # randombytes_buf, sodium_memzero
endif()

file(GLOB HEADERS "include/*.h")
file(GLOB SRC "src/*.cpp")

add_library(EmbeddedJSONSignature STATIC ${HEADERS} ${SRC} $<TARGET_OBJECTS:EmbeddedJSONSignature_mldsa>)
target_link_libraries(EmbeddedJSONSignature PRIVATE unofficial-sodium::sodium)
target_include_directories(EmbeddedJSONSignature PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_include_directories(EmbeddedJSONSignature PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/mldsa") # ejsig_mldsa.h only
target_compile_features(EmbeddedJSONSignature PUBLIC cxx_std_11)
if (EMBEDDEDJSONSIGNATURE_VERIFY_ONLY)
	# PUBLIC so EmbeddedJSONSignature.h leaves out the signing functions
	target_compile_definitions(EmbeddedJSONSignature PUBLIC EMBEDDEDJSONSIGNATURE_VERIFY_ONLY)
	target_compile_definitions(EmbeddedJSONSignature PRIVATE EJSIG_MLDSA_VERIFY_ONLY)
endif()

if (CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
	set(EMBEDDEDJSONSIGNATURE_IS_TOP_LEVEL ON)
else()
	set(EMBEDDEDJSONSIGNATURE_IS_TOP_LEVEL OFF)
endif()
option(EMBEDDEDJSONSIGNATURE_BUILD_TESTS "Build the tests" ${EMBEDDEDJSONSIGNATURE_IS_TOP_LEVEL})
if (EMBEDDEDJSONSIGNATURE_BUILD_TESTS)
	enable_testing()
	add_subdirectory(tests)
endif()
