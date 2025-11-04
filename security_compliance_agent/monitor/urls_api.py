from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import LogEntryViewSet, NetworkTrafficViewSet, TransactionViewSet

router = DefaultRouter()
router.register(r'logs', LogEntryViewSet)
router.register(r'network', NetworkTrafficViewSet)
router.register(r'transactions', TransactionViewSet)

urlpatterns = [
    path('', include(router.urls)),
]