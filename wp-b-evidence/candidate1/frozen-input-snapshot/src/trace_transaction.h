#pragma once
#include <vector>
#include <type_traits>
#include <utility>
namespace analyzer::trace {
// Preallocated ownership receipt, not a second fact store. When growth is
// needed the new buffer stays EMPTY until commit. Accepted objects are moved
// exactly once at commit; no whole-history copy or fallible rollback.
template<class T> class PreparedAppend {
    std::vector<T>& destination_;
    std::vector<T> storage_;
    T candidate_;
public:
    static std::size_t nextCapacity(const std::vector<T>& destination) noexcept {
        // Pinned MSVC14.44.35207 vector::_Calculate_growth: 1.5x, at least
        // size+1. All current bounded element counts are below max_size/2.
        const auto geometric=destination.capacity()+destination.capacity()/2;
        return geometric>destination.size()+1?geometric:destination.size()+1;
    }
    static std::size_t allocationBytes(const std::vector<T>& destination) noexcept {
        return destination.size()==destination.capacity()?nextCapacity(destination)*sizeof(T)+64:0;
    }
    PreparedAppend(std::vector<T>& destination,T candidate)
        :destination_(destination),candidate_(std::move(candidate)) {
        static_assert(std::is_nothrow_move_constructible_v<T>);
        if(destination_.size()==destination_.capacity())
            storage_.reserve(nextCapacity(destination_));
    }
    void commit() noexcept {
        if(storage_.capacity()) {
            for(auto& value:destination_)storage_.push_back(std::move(value));
            storage_.push_back(std::move(candidate_));destination_.swap(storage_);
        }else destination_.push_back(std::move(candidate_));
    }
    T& candidate() noexcept{return candidate_;}
};
}
