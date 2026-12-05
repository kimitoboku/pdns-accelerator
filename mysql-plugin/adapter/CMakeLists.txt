MYSQL_ADD_PLUGIN(pdns_handler
  plugin.cc
  protocol.cc
  wire.cc
  resolver.cc
  mysql_reader.cc
  MODULE_ONLY
  MODULE_OUTPUT_NAME "pdns_handler"
  SKIP_INSTALL
)
TARGET_INCLUDE_DIRECTORIES(pdns_handler PRIVATE
  ${CMAKE_SOURCE_DIR}/extra/rapidjson/include
)
TARGET_LINK_LIBRARIES(pdns_handler crypto)
