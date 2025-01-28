if(BUILD_SCITOKENS)
  add_unit_tests(
    SOURCES
      XrdSciTokens.cc
    LIBRARIES
      XrdSciTokensObj
  )
endif()
