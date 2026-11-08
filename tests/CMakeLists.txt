add_executable(EmbeddedJSONSignatureTests "main.cpp" "rfc10073_vectors.h")
target_link_libraries(EmbeddedJSONSignatureTests PRIVATE EmbeddedJSONSignature unofficial-sodium::sodium)
target_include_directories(EmbeddedJSONSignatureTests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../src") # CompositeMLDSA.h
add_test(NAME EmbeddedJSONSignatureTests COMMAND EmbeddedJSONSignatureTests)
