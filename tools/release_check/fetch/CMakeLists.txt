cmake_minimum_required(VERSION 3.22)
project(fetch_consumer LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# README, "FetchContent": pinned to a tag. release-check.sh names the
# repository to clone from -- a path or a URL -- and the commit or tag to
# pin, so the same consumer runs against a local clone and, in CI, against
# the job's own checkout.
if(NOT DEFINED BYOIO_REPOSITORY OR NOT DEFINED BYOIO_TAG)
  message(FATAL_ERROR "pass -DBYOIO_REPOSITORY=<path or URL> and -DBYOIO_TAG=<commit or tag>")
endif()
include(FetchContent)
FetchContent_Declare(byoio
  GIT_REPOSITORY ${BYOIO_REPOSITORY}
  GIT_TAG        ${BYOIO_TAG})
set(BYOIO_BUILD_TESTS OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(byoio)

add_executable(my_app ../consumer/consumer.cpp)
target_link_libraries(my_app PRIVATE byoio::stun byoio::turn byoio::ice byoio::crypto::openssl)
